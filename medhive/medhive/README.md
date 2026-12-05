# medhive

A medical honeypot that looks like one fictional hospital. It combines:
- an HL7 v2 interface engine (MLLP)
- a HAPI-style FHIR R4 server
- a public hospital website with an employee portal

All three share **one fake patient database** and write to one JSON-lines log. Go standard library only, one static binary. Hospital name, address, domain and patient locations are all set with options, so the same binary can be any hospital in any region.

## How the two sides connect
| Action | Result |
|---|---|
| HL7 `ADT^A01/A04/A05/A08/A28/A31` with a PID | Creates the patient, or updates it if the MRN already exists. It is immediately visible at `GET /fhir/Patient?identifier=<MRN>` |
| HL7 `QBP^Q22` (IHE PDQ patient search) | `RSP^K22` with PID segments built from the same patients FHIR serves |
| FHIR search / read | Includes patients registered over HL7 |
| A seeded MRN in any HL7 message or FHIR request | `canary_mrns` in the log, so you can link harvesting and reuse across protocols and IPs |

Anything an attacker writes stays visible for `-retain` (default 30m). Seed patients that get deleted or overwritten come back after that window.

## nginx front end (default)
`setup.sh` puts nginx in front of every web port, which is also how real HAPI servers and hospital sites are usually deployed:

    internet ──► nginx :80  (ACME + redirect to HTTPS)   ─┐
             ──► nginx :443 (website + fhir.<domain>)    ─┼─► medhive 127.0.0.1:8180
             ──► nginx :8080 (FHIR only, "exposed HAPI")  ─┘
             ──► medhive :2575 / :6661 (HL7, direct)

Scanners see `Server: nginx`, nginx's error pages and TLS stack, and nginx's handling of malformed requests, not Go's.
- **medhive still logs the real client.** nginx sends the client IP and port, the public port, HTTPS details, SNI, HTTP version and connection number in `X-Medhive-*` headers. medhive only trusts these from loopback (`-trust-proxy`), nginx overwrites them on every request, and they're removed before the request is logged.
- **Renewals go through nginx** (certbot webroot at `/var/www/acme`), so medhive is never stopped. Re-running setup on a server that used the old standalone setup migrates the certbot config automatically.
- **Want the old direct mode?** Use `--no-nginx`. That exposes Go's HTTP/TLS fingerprint.

## Website
Pages: home, Find a Doctor, Services, Patients & Visitors, About, Careers, Legal & Privacy, and the **Employee Portal** (`/employee/login`, `/employee/forgot`).
- **Logins** are logged as `web.login` with the username and password. The page always says "invalid", with a realistic delay, and after 5 tries in 15 minutes from one IP it shows "account locked". Password resets are logged as `web.password_reset`.
- **Canary staff.** The 18 physicians on Find a Doctor are generated from your seed key. If someone tries to log in or reset a password as one of them (`mwalker` or `mwalker@yourdomain`), the event gets `canary_user: true`. That means they harvested the doctor list and turned it into usernames.
- `robots.txt` blocks all crawlers, and also "disallows" a few tempting paths (`/ehr/`, `/backup/`) as bait. Every page sends `noindex` and `X-Robots-Tag` so real people won't find it through search engines.
- Unknown paths (`/wp-login.php`, `/.env` and so on) get a normal-looking 404 page, and every request is logged as `web.request`.

### Safety guardrails (keep these)
- **The Legal & Privacy page says plainly that this is a research system, not a healthcare provider.** Every page shows "call 911" in an emergency, and the login page warns not to enter real information.
- **No forms collect information from the public.** There's no patient portal sign-up, appointment request, payment or contact form. The only form is staff-facing.
- **Keep everything fictional.**
  - Use a street address that doesn't exist and 555-01xx phone numbers.
  - Use no photos of real people, and no accreditation logos or seals.
  - The doctor names are random combinations, so if one happens to match a real local physician, re-run with a different `--org-name` or seed key.

### Patient phone numbers
By default every patient number is `(<area code>) 555-01xx`, the range reserved for fiction. If you want numbers that don't look fake:
- **Use unassigned exchanges.** NANPA (nationalnanpa.com) publishes which central office codes (the middle three digits) are assigned in each area code. Pick a few listed as available or unassigned in your area codes and pass them to `--phone-exchanges`. Calls to an unassigned exchange reach no one. Codes do get assigned over time, so re-check every few months. The `247,318` in these examples is just an illustration, not a vetted choice.
- **Don't pick exchanges at random.** Attackers who steal "patient records" call, text and resell the phone numbers. A random real number sends that to a stranger.
- **Phone canaries are even better.** Get one or two numbers you control, like Google Voice or another cheap VoIP number, and pass them to `--canary-phones`. They go to the first patients in the list. A call or text to one of those numbers means harvested data is being used offline, and requests containing them are flagged in the log.

Changing these options only changes phone numbers. Names, MRNs and addresses stay the same for the same seed key.

### Customizing the pages
The templates are built in. To edit them, copy the `site/` folder (for example to `/etc/medhive/site`), change the HTML or CSS, and add `-site-dir /etc/medhive/site` to the unit's ExecStart. Templates use Go `html/template` with `{{.Org.Name}}`, `{{.Org.City}}`, `{{.Doctors}}` and similar fields.

**Publishing the code?** The defaults are deliberately generic ("Example General Hospital", example.org). Keep your real `setup.sh` command and domain out of any public repo, because they would identify your sensor.

## HL7 side
- MLLP framing, with several messages per connection and messages split across packets.
- Protocol-correct ACKs. Our ACK repeats the sender's control ID, swaps sender and receiver, uses the current time and the sender's HL7 version, and uses `ACK^<trigger>^ACK` for 2.4 and later.
- Garbage inside a frame gets `AR`, and unframed bytes get silence (enable `-hl7-lenient` to answer them).
- Idle timeout 90s, session cap 15m, 1 MiB per connection.
- Anything echoed back is cleaned of HL7 delimiters and control characters first.

## FHIR side
Presents as HAPI FHIR (`-hapi-version`, default 8.10.0):
- CapabilityStatement listing all 146 standard R4 resource types
- Search with HAPI-style `_getpages` paging, read, vread and history
- Create, update, patch, delete, and transaction/batch Bundles
- Bulk `$export` that never finishes, so every status poll is logged
- `Patient/$everything`
- JSON or XML, with `_pretty`
- HAPI-style OperationOutcome errors, and Spring Boot JSON 404s outside `/fhir`

## Quick install (Ubuntu/Debian)
    unzip medhive.zip && cd medhive
    sudo ./setup.sh --dry-run \
      --org-name "Albany Regional Hospital" --org-street "1400 Fictional Parkway" \
      --domain albanyregionalhospital.com,www.albanyregionalhospital.com,fhir.albanyregionalhospital.com \
      --locations "Albany,NY,12203 12206 12208 12209;Troy,NY,12180 12182;Schenectady,NY,12303 12304;Colonie,NY,12205" \
      --area-codes 518,838
    # looks right? run it again without --dry-run

Before running with `--domain`, create DNS A records for every name pointing at the droplet. Let's Encrypt has to reach them.

With that config you get:
| Address | What's there |
|---|---|
| `https://albanyregionalhospital.com`, `https://www.albanyregionalhospital.com` | The hospital website |
| `https://fhir.albanyregionalhospital.com/fhir` | The FHIR server. Other paths on this name return the Spring 404 |
| `http://` on port 80 | 301 redirect to HTTPS |
| `:8080` | Plain HTTP for website and FHIR (HAPI's default port) |
| `:2575`, `:6661` | HL7/MLLP |

Without `--domain`, use `--self-signed` or no TLS. FHIR is then at `/fhir` and the website at every other path.

To change the hospital or region later, re-run `setup.sh` with new options. The seed key is kept, so the fake patients and staff stay stable for the same name.

| Option | Controls |
|---|---|
| `--org-name` | Name on every page. The HL7 facility code is derived from it ("ALBANY_REGIONAL") unless `--facility` is given |
| `--org-street`, `--org-city`, `--org-state`, `--org-zip`, `--org-phone` | Footer and contact details. City, state and ZIP default to the first patient location, and the phone defaults to `(<area code>) 555-0100` |
| `--org-domain` | Domain used in the fake staff emails (defaults to your first `--domain`) |
| `--locations "City,ST,ZIP ZIP;City2,ST,ZIP"` | Where fake patients live, spread across all the locations |
| `--city/--state/--zips` | Shorthand for a single location |
| `--area-codes 518,838` | Area codes for fake phone numbers (`(<code>) 555-01xx` by default) |
| `--phone-exchanges 247,318` | Use these exchanges instead of 555-01xx, giving numbers like `(518) 318-4471`. **Only use exchanges that are unassigned in your area codes** (see below) |
| `--canary-phones "(518) 555-0143,..."` | Numbers you control, given to the first patients. Any FHIR, HL7 or web request containing one, in any format, is tagged `canary_mrns: ["phone:5185550143"]` |
| `--no-website` | FHIR and HL7 only |

With `--domain`, only your own names (and the bare IP) get the website or FHIR. Any other hostname, such as a stranger's domain whose stale DNS still points at your recycled IP, gets a plain nginx-style 404. Those requests are still logged, with `interaction: "unknown-host"`.

`setup.sh` does the following:
- Stops the old medpot/fhirpot services, and checks that the ports are free.
- Creates the `medhive` user and directories.
- Installs the binary. If you're not on x86_64, it builds from source when Go is present.
- Generates a seed key, and keeps the existing one on re-runs so canary MRNs never change.
- Sets up TLS. With Let's Encrypt, a renewal hook copies new certs and restarts the service.
- Writes a hardened systemd unit and logrotate config.
- Adds 1 GB of swap on machines under about 1.6 GB of RAM.
- Adds ufw allow rules, but only if ufw is already active. It never enables ufw, so it can't lock you out of SSH.
- Starts the service and runs a smoke test: it registers a patient over HL7 and confirms FHIR can see it.

The smoke test leaves one entry in the log, from 127.0.0.1 with MRN `SETUPTEST0`. Filter it out of your analysis.

To change the cover story, re-run with new options, for example `--facility MERCY_GEN --city Albany --zips 12203,12208`. `sudo ./setup.sh --help` lists everything. `sudo ./setup.sh --uninstall` removes the service but keeps the logs and seed key.

Back up `/etc/medhive/medhive.env`. If you rebuild the droplet with the same seed key, the same fake patients and canary MRNs come back.

## Smoke test
    printf '\x0bMSH|^~\\&|T|T|X|X|20260101||ADT^A01|T1|P|2.5.1\rPID|1||TEST123^^^X^MR||TEST^ONE||19900101|F\r\x1c\r' | nc -q2 <ip> 2575 | tr '\r' '\n'
    curl -s "http://<ip>:8080/fhir/Patient?identifier=TEST123&_pretty=true"

## Log events (every line has timestamp, sensor, protocol, src_ip, src_port, dst_port)
| eventid | key fields |
|---|---|
| `hl7.session.connect` / `hl7.session.closed` | session, duration_s, bytes_in, messages, reason |
| `hl7.data` | every raw chunk, `data_b64` |
| `hl7.message` | msh{...}, segments, hl7_valid, payload_b64, fhir_patient_id, pdq_params, pdq_results, canary_mrns |
| `fhir.request` | conn, method, uri, headers, authorization, body_b64, status, interaction, resource_type, tls, sni, canary_mrns |
| `web.request` | method, uri, host, headers, status, user_agent, interaction (`https-redirect` on port 80) |
| `web.login` / `web.password_reset` | username, password (login only), result, canary_user |

## Main flags
| Flag | Default |
|---|---|
| `-hl7-listen` | `:2575` (comma-separated; 6661 is a common Mirth port) |
| `-http-listen` | `:8080` |
| `-https-listen`, `-tls-cert`, `-tls-key` | off |
| `-hl7-app`, `-hl7-facility` | `HIS_IFACE`, derived from the org name |
| `-org-name`, `-org-street`, `-org-domain`, `-org-phone` | generic placeholders |
| `-patient-locations`, `-area-codes` | Springfield, IL / 217 |
| `-fhir-host` | none (path-based routing) |
| `-http-redirect-listen` | off (`:80` with TLS through setup.sh) |
| `-web`, `-site-dir` | on, built-in |
| `-seed-key` | **set it** |
| `-seed-patients` | `37` |
| `-mrn-system` | `urn:oid:2.16.840.1.113883.19.5.2` |
| `-max-resources` | `2000` |
| `-max-store-mb` | `64` |
| `-retain` | `30m` |
| `-hapi-version` | `8.10.0` |
| `-sensor` | `medhive` (written to every log line) |

Run `medhive -h` for the full list.

## Before going live: fidelity check
The FHIR error messages and headers are modelled on HAPI from memory. Compare against the real thing:

    docker run -p 8090:8080 hapiproject/hapi:latest
    for p in metadata 'Patient/1' 'Foo' 'Patient?foo=1' ''; do
      diff <(curl -s "localhost:8090/fhir/$p") <(curl -s "localhost:8080/fhir/$p") | head -20
    done

All message strings are constants at the top of `data.go`.
