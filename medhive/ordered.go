package main

// Ordered JSON objects. FHIR servers emit keys in a fixed order (resourceType
// first, then id, meta, ...) and FHIR XML requires element order, so plain Go
// maps would be an instant tell.

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

type kv struct {
	k string
	v any
}

type obj []kv

func (o obj) get(k string) any {
	for _, p := range o {
		if p.k == k {
			return p.v
		}
	}
	return nil
}

func (o obj) str(k string) string {
	if s, ok := o.get(k).(string); ok {
		return s
	}
	return ""
}

func (o obj) arr(k string) []any {
	a, _ := o.get(k).([]any)
	return a
}

func (o obj) without(keys ...string) obj {
	out := obj{}
outer:
	for _, p := range o {
		for _, k := range keys {
			if p.k == k {
				continue outer
			}
		}
		out = append(out, p)
	}
	return out
}

func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n")
}

func (o obj) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, p := range o {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(marshal(p.k))
		b.WriteByte(':')
		b.Write(marshal(p.v))
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// decodeOrdered parses JSON keeping key order. Depth is capped.
func decodeOrdered(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("nesting too deep")
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := t.(json.Delim)
	if !ok {
		return t, nil
	}
	switch d {
	case '{':
		o := obj{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, _ := kt.(string)
			v, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			o = append(o, kv{k, v})
		}
		_, err = dec.Token()
		return o, err
	case '[':
		a := []any{}
		for dec.More() {
			v, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		}
		_, err = dec.Token()
		return a, err
	}
	return nil, fmt.Errorf("unexpected %v", d)
}

// ---------- FHIR XML ----------

var xmlName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func toFHIRXML(res obj, pretty bool) []byte {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
	if pretty {
		b.WriteByte('\n')
	}
	writeXMLResource(&b, res, 0, pretty)
	return []byte(b.String())
}

func xline(b *strings.Builder, ind int, pretty bool, s string) {
	if pretty {
		b.WriteString(strings.Repeat("   ", ind))
	}
	b.WriteString(s)
	if pretty {
		b.WriteByte('\n')
	}
}

func esc(s string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func writeXMLResource(b *strings.Builder, o obj, ind int, pretty bool) {
	rt := o.str("resourceType")
	if !xmlName.MatchString(rt) {
		rt = "Basic"
	}
	xline(b, ind, pretty, "<"+rt+` xmlns="http://hl7.org/fhir">`)
	for _, p := range o {
		if p.k != "resourceType" {
			writeXMLField(b, p.k, p.v, ind+1, pretty)
		}
	}
	xline(b, ind, pretty, "</"+rt+">")
}

func wellFormed(s string) bool {
	d := xml.NewDecoder(strings.NewReader(s))
	for {
		_, err := d.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
	}
}

func writeXMLField(b *strings.Builder, name string, v any, ind int, pretty bool) {
	if !xmlName.MatchString(name) {
		return
	}
	switch x := v.(type) {
	case nil:
	case []any:
		for _, e := range x {
			writeXMLField(b, name, e, ind, pretty)
		}
	case obj:
		if x.get("resourceType") != nil {
			xline(b, ind, pretty, "<"+name+">")
			writeXMLResource(b, x, ind+1, pretty)
			xline(b, ind, pretty, "</"+name+">")
			return
		}
		xline(b, ind, pretty, "<"+name+">")
		for _, p := range x {
			writeXMLField(b, p.k, p.v, ind+1, pretty)
		}
		xline(b, ind, pretty, "</"+name+">")
	case string:
		if name == "div" && strings.HasPrefix(x, "<div") && wellFormed(x) {
			xline(b, ind, pretty, x)
			return
		}
		xline(b, ind, pretty, "<"+name+` value="`+esc(x)+`"/>`)
	default:
		xline(b, ind, pretty, "<"+name+` value="`+esc(fmt.Sprint(x))+`"/>`)
	}
}
