package isolation

// Masking delivered secret values (design §9). The algorithm (which forms
// of a value are caught, overlaps, a value split across writes) is
// agentkit/secretmask's, the one copy every consumer shares; this file is
// where isolation applies it.
//
// What masking is FOR: accidental spillage. A token a build prints in a
// debug line, a .env one exec wrote and another cat'd, a file secret's
// trailing newline, a PEM on a pty, a job's argv in a listing, an event
// that quotes a path. It is NOT a guard against intentional exfiltration:
// a process that holds a secret can always encode it in a form no masker
// knows. The controls for intent are which secrets a box gets at all and
// trust's consent (docs/isolation-security.md, "Masking").
//
// Where it applies. A box holds ONE secretmask.Masker, its record's
// (record.mask): every value delivered in the box joins it (the box's own
// Secrets and SecretFiles, a workspace grant's, a resource's, each exec's
// Secrets and SecretFiles) and stays for the box's life. Every exec's
// stdout and stderr (and so a job's ring, its replay and the strays'
// ring), in the box and in its workspaces, is masked with that WHOLE set
// as it is at each write, not with the values of the exec that delivered
// them: a value exec A wrote to disk is masked when exec B prints it. So
// are JobInfo's Argv, Name and exit reason (Jobs, and every event that
// carries one) and every string field of every recorded Event (maskEvent).
// ExecSpec.NoMask leaves out of the exec's own streams only the values it
// alone brought (Without): the caller holds those already.

import (
	"reflect"
	"strings"

	"github.com/iodesystems/agentkit/secretmask"
)

// maskWith is what a masked value is replaced by.
const maskWith = secretmask.Mask

// secretValues is the values of KEY=VALUE entries.
func secretValues(kvs []string) []string {
	var vs []string
	for _, kv := range kvs {
		if _, v, ok := strings.Cut(kv, "="); ok && v != "" {
			vs = append(vs, v)
		}
	}
	return vs
}

// maskEvent is ev with EVERY string in it masked, at any depth (Access,
// Job and its exit, DNS, Disk, Cleanup, Resource, labels, map keys and
// values): generic, by reflection, so a field added to Event or to any
// type it carries is masked without anyone remembering to (the record
// once skipped DNS and Disk, and a refused name quoted a value in clear).
// ev's pointers, slices and maps are the caller's: what is reachable is
// copied, never written through.
func maskEvent(m *secretmask.Masker, ev Event) Event {
	if m.Empty() {
		return ev
	}
	return maskValue(m, reflect.ValueOf(ev)).Interface().(Event)
}

// maskJobInfo is j masked as maskEvent masks it (Jobs: a listing is as
// public as the record).
func maskJobInfo(m *secretmask.Masker, j JobInfo) JobInfo {
	if m.Empty() {
		return j
	}
	return maskValue(m, reflect.ValueOf(j)).Interface().(JobInfo)
}

// maskValue is a deep copy of v with every string masked. A struct's
// unexported fields (time.Time's) are copied as they are: nothing in them
// is text a caller reads.
func maskValue(m *secretmask.Masker, v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.String:
		out := reflect.New(v.Type()).Elem()
		out.SetString(m.String(v.String()))
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(maskValue(m, v.Elem()))
		return out
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := 0; i < v.NumField(); i++ {
			if out.Field(i).CanSet() {
				out.Field(i).Set(maskValue(m, v.Field(i)))
			}
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(maskValue(m, v.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(maskValue(m, v.Index(i)))
		}
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		it := v.MapRange()
		for it.Next() {
			out.SetMapIndex(maskValue(m, it.Key()), maskValue(m, it.Value()))
		}
		return out
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(maskValue(m, v.Elem()))
		return out
	}
	return v
}
