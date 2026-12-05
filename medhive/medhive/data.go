package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- server-error messages ----------
// Wording modelled on HAPI FHIR. Compare these against a real HAPI instance
// of the version you advertise and adjust here; they are all in one place.
const (
	msgNotKnown      = "HAPI-2001: Resource %s/%s is not known"
	msgUnknownType   = "HAPI-0302: Unknown resource type '%s' - Server knows how to handle: [%s]"
	msgUnknownOp     = "HAPI-0389: Invalid request: The FHIR endpoint on this server does not know how to handle %s operation[%s] with parameters [%s]"
	msgBaseURL       = "HAPI-0388: This is the base URL of FHIR server. Unable to handle this request, as it does not contain a resource type or operation name."
	msgParseFail     = "HAPI-0450: Failed to parse request body as JSON resource. Error was: HAPI-1861: Failed to parse JSON encoded FHIR content: %s"
	msgWrongType     = "HAPI-0451: Incorrect resource type found, expected \"%s\" but found \"%s\""
	msgUnknownParam  = "HAPI-0524: Unknown search parameter \"%s\" for resource type \"%s\". Valid search parameters for this search are: [%s]"
	msgDeleted       = "Successfully deleted 1 resource(s). Took %dms."
	msgSearchExpired = "HAPI-0417: Search ID \"%s\" does not exist and may have expired"
	msgUnknownJob    = "HAPI-2040: Unknown job ID: %s"
	msgGone          = "HAPI-2244: Resource %s/%s was deleted at %s"
	msgVersionGone   = "HAPI-0979: Version \"%s\" is not valid for resource %s/%s"
)

var r4Types = strings.Fields(`Account ActivityDefinition AdverseEvent AllergyIntolerance Appointment
AppointmentResponse AuditEvent Basic Binary BiologicallyDerivedProduct BodyStructure Bundle
CapabilityStatement CarePlan CareTeam CatalogEntry ChargeItem ChargeItemDefinition Claim
ClaimResponse ClinicalImpression CodeSystem Communication CommunicationRequest
CompartmentDefinition Composition ConceptMap Condition Consent Contract Coverage
CoverageEligibilityRequest CoverageEligibilityResponse DetectedIssue Device DeviceDefinition
DeviceMetric DeviceRequest DeviceUseStatement DiagnosticReport DocumentManifest DocumentReference
EffectEvidenceSynthesis Encounter Endpoint EnrollmentRequest EnrollmentResponse EpisodeOfCare
EventDefinition Evidence EvidenceVariable ExampleScenario ExplanationOfBenefit FamilyMemberHistory
Flag Goal GraphDefinition Group GuidanceResponse HealthcareService ImagingStudy Immunization
ImmunizationEvaluation ImmunizationRecommendation ImplementationGuide InsurancePlan Invoice Library
Linkage List Location Measure MeasureReport Media Medication MedicationAdministration
MedicationDispense MedicationKnowledge MedicationRequest MedicationStatement MedicinalProduct
MedicinalProductAuthorization MedicinalProductContraindication MedicinalProductIndication
MedicinalProductIngredient MedicinalProductInteraction MedicinalProductManufactured
MedicinalProductPackaged MedicinalProductPharmaceutical MedicinalProductUndesirableEffect
MessageDefinition MessageHeader MolecularSequence NamingSystem NutritionOrder Observation
ObservationDefinition OperationDefinition OperationOutcome Organization OrganizationAffiliation
Parameters Patient PaymentNotice PaymentReconciliation Person PlanDefinition Practitioner
PractitionerRole Procedure Provenance Questionnaire QuestionnaireResponse RelatedPerson
RequestGroup ResearchDefinition ResearchElementDefinition ResearchStudy ResearchSubject
RiskAssessment RiskEvidenceSynthesis Schedule SearchParameter ServiceRequest Slot Specimen
SpecimenDefinition StructureDefinition StructureMap Subscription Substance SubstanceNucleicAcid
SubstancePolymer SubstanceProtein SubstanceReferenceInformation SubstanceSourceMaterial
SubstanceSpecification SupplyDelivery SupplyRequest Task TerminologyCapabilities TestReport
TestScript ValueSet VerificationResult VisionPrescription`)

var typeSet = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range r4Types {
		m[t] = true
	}
	return m
}()

var patientParams = []string{"_id", "_lastUpdated", "active", "address", "address-city",
	"address-postalcode", "address-state", "birthdate", "family", "gender", "given",
	"identifier", "name", "phone", "telecom"}

// Parameters that control results rather than filter them.
var resultParams = map[string]bool{"_count": true, "_summary": true, "_sort": true,
	"_include": true, "_revinclude": true, "_total": true, "_elements": true,
	"_format": true, "_pretty": true, "_contained": true, "_containedType": true}

// ---------- store ----------

type entry struct {
	res     obj
	version int
	updated time.Time
	expires time.Time // zero = never (seed data)
	gone    time.Time // seed "deleted" until this time
	size    int       // approximate bytes held
	orig    *entry    // pristine copy of seed data, restored after tampering
}

type store struct {
	mu      sync.Mutex
	m       map[string]map[string]*entry
	nextID  int64
	count   int
	max     int
	bytes   int
	maxB    int
	retain  time.Duration
	canary  map[string]bool // seeded MRNs
	phoneC  map[string]bool // canary phone numbers, 10 digits
	searchM map[string]savedSearch
	jobs    map[string]time.Time
}

type savedSearch struct {
	typ     string
	ids     []string
	self    string
	created time.Time
}

func newStore(max, maxBytes int, retain time.Duration) *store {
	s := &store{m: map[string]map[string]*entry{}, max: max, maxB: maxBytes, retain: retain,
		canary: map[string]bool{}, phoneC: map[string]bool{}, searchM: map[string]savedSearch{}, jobs: map[string]time.Time{}}
	go s.sweep()
	return s
}

func (s *store) sweep() {
	for range time.Tick(time.Minute) {
		now := time.Now()
		s.mu.Lock()
		for _, byID := range s.m {
			for id, e := range byID {
				if !e.expires.IsZero() && now.After(e.expires) {
					if e.orig != nil { // attacker-modified seed: restore it
						o := e.orig
						s.bytes += o.size - e.size
						*e = *o
						e.orig = o
						continue
					}
					delete(byID, id)
					s.count--
					s.bytes -= e.size
				}
			}
		}
		for k, v := range s.searchM {
			if now.Sub(v.created) > time.Hour {
				delete(s.searchM, k)
			}
		}
		for k, v := range s.jobs {
			if now.Sub(v) > 24*time.Hour {
				delete(s.jobs, k)
			}
		}
		s.mu.Unlock()
	}
}

func fhirTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000+00:00")
}

// stamp sets id and meta on a resource, keeping resourceType first.
func stamp(res obj, typ, id string, version int, t time.Time) obj {
	meta := obj{{"versionId", strconv.Itoa(version)}, {"lastUpdated", fhirTime(t)},
		{"source", "#" + randID(16)}}
	out := obj{{"resourceType", typ}, {"id", id}, {"meta", meta}}
	return append(out, res.without("resourceType", "id", "meta")...)
}

// put creates or updates. id=="" allocates a new id. Returns entry, created?, ok (false when full).
func (s *store) put(typ, id string, res obj, seed bool, t time.Time) (entry, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[typ] == nil {
		s.m[typ] = map[string]*entry{}
	}
	if id == "" {
		s.nextID += 1 + int64(rand.IntN(2))
		id = strconv.FormatInt(s.nextID, 10)
	}
	e, exists := s.m[typ][id]
	newRes := stamp(res, typ, id, 1, t)
	size := len(marshal(newRes)) + 256
	old := 0
	if exists {
		old = e.size
	}
	if !seed && s.bytes-old+size > s.maxB {
		return entry{}, false, false
	}
	if !exists {
		if s.count >= s.max {
			return entry{}, false, false
		}
		e = &entry{}
		s.m[typ][id] = e
		s.count++
	}
	s.bytes += size - old
	e.size = size
	e.version++
	e.updated = t
	e.gone = time.Time{}
	e.res = stamp(res, typ, id, e.version, t)
	if seed {
		h := sha256.Sum256([]byte(typ + "/" + id + "/" + t.String()))
		const a = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
		src := make([]byte, 16)
		for i := range src {
			src[i] = a[int(h[i])%len(a)]
		}
		e.res.get("meta").(obj)[2].v = "#" + string(src)
	}
	if seed {
		cp := *e
		e.orig = &cp
	} else {
		e.expires = time.Now().Add(s.retain)
	}
	return *e, !exists, true
}

// get returns the entry; deleted=true when it exists but is (temporarily) deleted.
func (s *store) get(typ, id string) (entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[typ][id]
	if !ok || time.Now().Before(e.gone) {
		return entry{}, false
	}
	return *e, true
}

func (s *store) isGone(typ, id string) (time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.m[typ][id]; ok && time.Now().Before(e.gone) {
		return e.updated, true
	}
	return time.Time{}, false
}

// del removes attacker data; seed data is hidden for the retain period, then comes back.
func (s *store) del(typ, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[typ][id]
	if !ok || time.Now().Before(e.gone) {
		return false
	}
	if e.orig != nil {
		e.gone = time.Now().Add(s.retain)
		if e.expires.IsZero() || e.expires.Before(e.gone) {
			e.expires = e.gone // restore the pristine copy when it reappears
		}
		e.updated = time.Now()
		return true
	}
	delete(s.m[typ], id)
	s.count--
	s.bytes -= e.size
	return true
}

// findByMRN returns the id of a visible Patient with this MRN, or "".
func (s *store) findByMRN(mrn string) string {
	for _, e := range s.list("Patient") {
		for _, id := range e.res.arr("identifier") {
			if io, ok := id.(obj); ok && io.str("value") == mrn {
				return e.res.str("id")
			}
		}
	}
	return ""
}

// canaryHits lists seeded MRNs found in text. The canary set is read-only after seeding.
func (s *store) canaryHits(text string) []string {
	var hits []string
	for mrn := range s.canary {
		if strings.Contains(text, mrn) {
			hits = append(hits, mrn)
		}
	}
	if len(s.phoneC) > 0 {
		digits := onlyDigits(text)
		for p := range s.phoneC {
			if strings.Contains(digits, p) {
				hits = append(hits, "phone:"+p)
			}
		}
	}
	sort.Strings(hits)
	return hits
}

func (s *store) list(typ string) []entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]entry, 0, len(s.m[typ]))
	now := time.Now()
	for _, e := range s.m[typ] {
		if now.Before(e.gone) {
			continue
		}
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := strconv.Atoi(out[i].res.str("id"))
		b, _ := strconv.Atoi(out[j].res.str("id"))
		return a < b
	})
	return out
}

func (s *store) saveSearch(ss savedSearch) string {
	id := uuid()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.searchM) > 5000 {
		for k := range s.searchM {
			delete(s.searchM, k)
			break
		}
	}
	s.searchM[id] = ss
	return id
}

func (s *store) loadSearch(id string) (savedSearch, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.searchM[id]
	return ss, ok
}

// ---------- synthetic seed patients ----------

var givenM = strings.Fields("James Robert Michael David William Joseph Thomas Charles Daniel Matthew Anthony Mark Kevin Brian Luis Carlos Jose Andre Marcus Samuel Wei Raj")
var givenF = strings.Fields("Mary Patricia Jennifer Linda Elizabeth Barbara Susan Jessica Sarah Karen Maria Ana Rosa Lisa Nancy Michelle Angela Keisha Mei Priya Fatima Grace")
var families = strings.Fields("Smith Johnson Williams Brown Jones Garcia Miller Davis Rodriguez Martinez Hernandez Lopez Gonzalez Wilson Anderson Thomas Taylor Moore Jackson Martin Lee Perez Thompson White Harris Clark Lewis Robinson Walker Young Allen King Wright Scott Torres Nguyen Hill Flores Green Adams Nelson Baker Rivera Campbell Mitchell Chen Patel Kim Cohen Murphy")
var streets = strings.Fields("Washington Madison Central State Western Delaware Main Oak Maple Elm Hudson Lake Park Pine River Church Union Lincoln Jefferson Highland Cedar Chestnut Spring Mill Ridge Academy Clinton Franklin")
var suffixes = []string{"Ave", "Avenue", "St", "Street", "Rd", "Dr", "Pl", "Ln"}

// location is a city/state with the ZIP codes patients there can have.
type location struct {
	city, state string
	zips        []string
}

// parseLocations reads "City,ST,zip zip zip;City2,ST,zip".
func parseLocations(spec string) ([]location, error) {
	var out []location
	for _, part := range strings.Split(spec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		f := strings.SplitN(part, ",", 3)
		if len(f) != 3 {
			return nil, fmt.Errorf("location %q: want City,ST,ZIP [ZIP...]", part)
		}
		zips := strings.FieldsFunc(f[2], func(r rune) bool { return r == ' ' || r == '|' || r == '/' })
		if len(zips) == 0 || strings.TrimSpace(f[0]) == "" || strings.TrimSpace(f[1]) == "" {
			return nil, fmt.Errorf("location %q: city, state and at least one ZIP required", part)
		}
		out = append(out, location{strings.TrimSpace(f[0]), strings.ToUpper(strings.TrimSpace(f[1])), zips})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no locations given")
	}
	return out, nil
}

func onlyDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

// phonePlan controls fake patient phone numbers.
type phonePlan struct {
	exchanges []string // 3-digit exchanges to use instead of 555-01xx
	canaries  []string // 10-digit numbers you control, given to the first patients
}

func fmtPhone(d string) string { return "(" + d[:3] + ") " + d[3:6] + "-" + d[6:] }

func seedPatients(s *store, n int, key, mrnSystem string, locs []location, areaCodes []string, pp phonePlan) {
	h := sha256.Sum256([]byte("fhirpot-seed:" + key))
	rng := rand.New(rand.NewPCG(binary.LittleEndian.Uint64(h[:8]), binary.LittleEndian.Uint64(h[8:16])))
	s.nextID = int64(1000 + rng.IntN(800))
	now := time.Now().UTC().Truncate(24 * time.Hour) // stable across restarts within a day
	for i := 0; i < n; i++ {
		female := rng.IntN(2) == 0
		given := givenM[rng.IntN(len(givenM))]
		gender := "male"
		if female {
			given = givenF[rng.IntN(len(givenF))]
			gender = "female"
		}
		givens := []any{given}
		if rng.IntN(3) == 0 {
			givens = append(givens, string(rune('A'+rng.IntN(26))))
		}
		family := families[rng.IntN(len(families))]
		mrn := fmt.Sprintf("%08d", 10000000+rng.IntN(89999999))
		s.canary[mrn] = true
		dob := time.Date(1938+rng.IntN(80), time.Month(1+rng.IntN(12)), 1+rng.IntN(28), 0, 0, 0, 0, time.UTC)
		ac := areaCodes[rng.IntN(len(areaCodes))]
		phone := fmt.Sprintf("(%s) 555-01%02d", ac, rng.IntN(100))
		if len(pp.exchanges) > 0 { // separate generator: keeps names/MRNs identical
			ph := sha256.Sum256([]byte(fmt.Sprintf("medhive-phone:%s:%d", key, i)))
			x := binary.LittleEndian.Uint32(ph[:4])
			phone = fmt.Sprintf("(%s) %s-%04d", ac, pp.exchanges[int(x%uint32(len(pp.exchanges)))], (x>>8)%10000)
		}
		if i < len(pp.canaries) {
			phone = fmtPhone(pp.canaries[i])
			s.phoneC[pp.canaries[i]] = true
		}
		loc := locs[rng.IntN(len(locs))]
		street := fmt.Sprintf("%d %s %s", 10+rng.IntN(2400), streets[rng.IntN(len(streets))], suffixes[rng.IntN(len(suffixes))])
		line := []any{street}
		if rng.IntN(3) == 0 {
			line = append(line, fmt.Sprintf("Apt %d%c", 1+rng.IntN(20), 'A'+rng.IntN(8)))
		}
		p := obj{
			{"identifier", []any{obj{
				{"use", "usual"},
				{"type", obj{{"coding", []any{obj{{"system", "http://terminology.hl7.org/CodeSystem/v2-0203"}, {"code", "MR"}, {"display", "Medical Record Number"}}}}}},
				{"system", mrnSystem}, {"value", mrn}}}},
			{"active", true},
			{"name", []any{obj{{"use", "official"}, {"family", family}, {"given", givens}}}},
			{"telecom", []any{obj{{"system", "phone"}, {"value", phone}, {"use", []string{"home", "mobile"}[rng.IntN(2)]}}}},
			{"gender", gender},
			{"birthDate", dob.Format("2006-01-02")},
			{"address", []any{obj{{"use", "home"}, {"line", line}, {"city", loc.city}, {"state", loc.state},
				{"postalCode", loc.zips[rng.IntN(len(loc.zips))]}, {"country", "US"}}}},
		}
		t := now.Add(-time.Duration(rng.IntN(400*24)) * time.Hour).Add(-time.Duration(rng.IntN(86400)) * time.Second)
		s.nextID += 1 + int64(rng.IntN(40))
		s.put("Patient", strconv.FormatInt(s.nextID, 10), p, true, t)
	}
	// New resources get IDs that keep rising across restarts (HAPI never reuses
	// an ID). One step per 20 s since 2026-01-01 stays ahead of normal use.
	if base := int64(time.Since(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Seconds() / 20); base > s.nextID {
		s.nextID = base
	}
}

// patientMatches applies the Patient search parameters we understand.
func patientMatches(p obj, params map[string][]string) bool {
	lower := strings.ToLower
	startsAny := func(vals []string, want string) bool {
		for _, v := range vals {
			if strings.HasPrefix(lower(v), lower(want)) {
				return true
			}
		}
		return false
	}
	var families, givens, phones []string
	for _, n := range p.arr("name") {
		if no, ok := n.(obj); ok {
			families = append(families, no.str("family"))
			for _, g := range no.arr("given") {
				if gs, ok := g.(string); ok {
					givens = append(givens, gs)
				}
			}
		}
	}
	for _, t := range p.arr("telecom") {
		if to, ok := t.(obj); ok {
			phones = append(phones, to.str("value"))
		}
	}
	var addr obj
	if a := p.arr("address"); len(a) > 0 {
		addr, _ = a[0].(obj)
	}
	for k, vs := range params {
		base := strings.SplitN(k, ":", 2)[0]
		for _, v := range vs {
			ok := false
			for _, alt := range strings.Split(v, ",") { // comma = OR
				switch base {
				case "_id":
					ok = ok || p.str("id") == alt
				case "family":
					ok = ok || startsAny(families, alt)
				case "given":
					ok = ok || startsAny(givens, alt)
				case "name":
					ok = ok || startsAny(families, alt) || startsAny(givens, alt)
				case "gender":
					ok = ok || p.str("gender") == alt
				case "birthdate":
					ok = ok || strings.HasPrefix(p.str("birthDate"), strings.TrimLeft(alt, "eqgtlsbn"))
				case "phone", "telecom":
					digits := func(s string) string {
						return strings.Map(func(r rune) rune {
							if r >= '0' && r <= '9' {
								return r
							}
							return -1
						}, s)
					}
					for _, ph := range phones {
						ok = ok || (digits(alt) != "" && strings.Contains(digits(ph), digits(alt)))
					}
				case "identifier":
					val := alt
					if i := strings.LastIndex(alt, "|"); i >= 0 {
						val = alt[i+1:]
					}
					for _, id := range p.arr("identifier") {
						if io, okk := id.(obj); okk && io.str("value") == val {
							ok = true
						}
					}
				case "address-city":
					ok = ok || (addr != nil && strings.HasPrefix(lower(addr.str("city")), lower(alt)))
				case "address-state":
					ok = ok || (addr != nil && strings.EqualFold(addr.str("state"), alt))
				case "address-postalcode":
					ok = ok || (addr != nil && strings.HasPrefix(addr.str("postalCode"), alt))
				case "active":
					ok = ok || alt == "true"
				default:
					ok = true // accepted but not filtered (_lastUpdated, address)
				}
			}
			if !ok {
				return false
			}
		}
	}
	return true
}
