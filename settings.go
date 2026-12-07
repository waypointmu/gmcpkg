package gmcpkg

// Package settings (part II, section 3A): typed values the player sets and the package reads.
// The checks follow the engine's, so existing schemas move over unchanged except that a number
// setting writes default, min and max as decimal strings.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Setting types.
const (
	SettingBool   = "bool"
	SettingInt    = "int"
	SettingNumber = "number"
	SettingString = "string"
	SettingChoice = "choice"
	SettingColour = "colour"
)

// Setting is one declared setting. After a package is opened, Default is a bool, int64,
// float64 or string according to Type.
type Setting struct {
	Key      string   `json:"key"`
	Type     string   `json:"type"`
	Default  any      `json:"default,omitempty"`
	Label    string   `json:"label,omitempty"`
	Help     string   `json:"help,omitempty"`
	Choices  []string `json:"choices,omitempty"`
	Min      *float64 `json:"min,omitempty"`
	Max      *float64 `json:"max,omitempty"`
	Secret   bool     `json:"secret,omitempty"`
	PerWorld bool     `json:"perWorld,omitempty"`
}

// UnmarshalJSON accepts a bound as a number or as a decimal string.
func (s *Setting) UnmarshalJSON(b []byte) error {
	type plain Setting
	var in struct {
		plain
		Min json.RawMessage `json:"min"`
		Max json.RawMessage `json:"max"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*s = Setting(in.plain)
	for _, f := range []struct {
		raw json.RawMessage
		to  **float64
	}{{in.Min, &s.Min}, {in.Max, &s.Max}} {
		if len(f.raw) == 0 || string(f.raw) == "null" {
			continue
		}
		text := strings.Trim(string(f.raw), `"`)
		v, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("settings: bound %s is not a number", f.raw)
		}
		*f.to = &v
	}
	return nil
}

var settingKeyRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// checkSettings checks a schema and normalises it in place.
func checkSettings(specs []Setting) error {
	l := rules.Limits
	if len(specs) > l.Settings {
		return fmt.Errorf("settings: %d declared, at most %d", len(specs), l.Settings)
	}
	seen := map[string]bool{}
	for i := range specs {
		s := &specs[i]
		lower := strings.ToLower(s.Key)
		if len(s.Key) > l.SettingKey || !settingKeyRe.MatchString(s.Key) || seen[lower] {
			return fmt.Errorf("settings: bad or repeated key %q", s.Key)
		}
		seen[lower] = true
		where := "settings." + s.Key
		switch s.Type {
		case "enum":
			s.Type = SettingChoice
		case "color":
			s.Type = SettingColour
		}
		if !slices.Contains(rules.SettingTypes, s.Type) {
			return fmt.Errorf("%s: unknown type %q", where, s.Type)
		}
		if chars(s.Label) > l.SettingLabel || chars(s.Help) > l.SettingHelp {
			return fmt.Errorf("%s: label or help too long", where)
		}
		if s.Type == SettingChoice {
			if len(s.Choices) == 0 || len(s.Choices) > l.SettingChoices {
				return fmt.Errorf("%s: a choice needs 1 to %d choices", where, l.SettingChoices)
			}
			cs := map[string]bool{}
			for _, c := range s.Choices {
				if c == "" || chars(c) > l.SettingLabel || cs[strings.ToLower(c)] {
					return fmt.Errorf("%s: choice %q is empty, too long or given twice", where, c)
				}
				cs[strings.ToLower(c)] = true
			}
		} else if len(s.Choices) > 0 {
			return fmt.Errorf("%s: choices are for a choice setting", where)
		}
		numeric := s.Type == SettingInt || s.Type == SettingNumber
		if (s.Min != nil || s.Max != nil) && (!numeric || s.Min != nil && s.Max != nil && *s.Min > *s.Max) {
			return fmt.Errorf("%s: bad min or max", where)
		}
		if s.Default == nil {
			switch {
			case s.Type == SettingBool:
				s.Default = false
			case s.Type == SettingChoice:
				s.Default = s.Choices[0]
			case s.Type == SettingColour:
				s.Default = "#000000"
			case s.Type == SettingString:
				s.Default = ""
			case s.Min != nil && *s.Min > 0:
				s.Default = math.Ceil(*s.Min)
				if s.Type == SettingNumber {
					s.Default = *s.Min
				}
			case s.Max != nil && *s.Max < 0:
				s.Default = math.Floor(*s.Max)
				if s.Type == SettingNumber {
					s.Default = *s.Max
				}
			default:
				s.Default = float64(0)
			}
		}
		v, err := s.Coerce(s.Default)
		if err != nil {
			return fmt.Errorf("%s: default: %w", where, err)
		}
		s.Default = v
	}
	return nil
}

// ErrSettingValue is wrapped by every refusal of a value.
var ErrSettingValue = errors.New("not a valid value")

// Coerce turns a value from a script, JSON or typed text into the setting's type, checking
// bounds and choices. A bool takes on/off, true/false, yes/no and 1/0 as text.
func (s Setting) Coerce(v any) (any, error) {
	bad := fmt.Errorf("%w for %s (%s): %v", ErrSettingValue, s.Key, s.Type, v)
	switch s.Type {
	case SettingBool:
		switch x := v.(type) {
		case bool:
			return x, nil
		case string:
			switch strings.ToLower(strings.TrimSpace(x)) {
			case "on", "true", "yes", "1":
				return true, nil
			case "off", "false", "no", "0":
				return false, nil
			}
		}
	case SettingInt, SettingNumber:
		var f float64
		var err error
		switch x := v.(type) {
		case float64:
			f = x
		case int:
			f = float64(x)
		case int64:
			f = float64(x)
		case json.Number:
			f, err = x.Float64()
		case string:
			f, err = strconv.ParseFloat(strings.TrimSpace(x), 64)
		default:
			return nil, bad
		}
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || s.Min != nil && f < *s.Min || s.Max != nil && f > *s.Max {
			return nil, bad
		}
		if s.Type == SettingNumber {
			return f, nil
		}
		if f == math.Trunc(f) && math.Abs(f) <= 1<<53 {
			return int64(f), nil
		}
	case SettingString:
		if x, ok := v.(string); ok && len(x) <= rules.Limits.SettingString {
			return x, nil
		}
	case SettingChoice:
		if x, ok := v.(string); ok {
			for _, c := range s.Choices {
				if strings.EqualFold(c, strings.TrimSpace(x)) {
					return c, nil
				}
			}
		}
	case SettingColour:
		if x, ok := v.(string); ok {
			if c := strings.ToLower(strings.TrimSpace(x)); colourRe.MatchString(c) {
				return c, nil
			}
		}
	}
	return nil, bad
}

var colourRe = regexp.MustCompile(`^#([0-9a-f]{3}|[0-9a-f]{6})$`)
