package fleet

import "strconv"

// FillPackageDefaults completes a sensor policy (or /sensor/policy/metadata)
// response in place: settings in configuration.metadata that have no
// cl:default get the default the same setting has in packages.metadata.
//
// Fleet Manager 29.2.12 dropped cl:default from the settings of some
// Corelight packages (detect_traceroute, local_subnets, vpn_insights,
// zeek_community_id and others), while packages.metadata still carries
// them. Without this, a setting whose real default is 1 or 180 looks as if
// its default were 0 or empty. It returns the number of defaults filled.
func FillPackageDefaults(pol map[string]any) int {
	meta, _ := pol["configuration.metadata"].(map[string]any)
	props, _ := meta["properties"].(map[string]any)
	pkgs, _ := pol["packages.metadata"].([]any)
	if len(props) == 0 || len(pkgs) == 0 {
		return 0
	}
	defaults := map[string]any{}
	var walk func(any)
	walk = func(x any) {
		switch v := x.(type) {
		case map[string]any:
			if k, ok := v["key"].(string); ok {
				if d, ok := v["default"]; ok && d != nil {
					if _, seen := defaults[k]; !seen {
						defaults[k] = d
					}
				}
			}
			for _, c := range v {
				walk(c)
			}
		case []any:
			for _, c := range v {
				walk(c)
			}
		}
	}
	for _, p := range pkgs {
		if m, ok := p.(map[string]any); ok {
			walk(m["metadata"])
		}
	}
	n := 0
	for key, v := range props {
		prop, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if _, has := prop["cl:default"]; has {
			continue
		}
		d, ok := defaults[key]
		if !ok {
			continue
		}
		prop["cl:default"] = clDefault(d)
		n++
	}
	return n
}

// clDefault writes a packages.metadata default the way configuration.metadata
// spells cl:default: a string, with booleans as "1" or "0".
func clDefault(d any) string {
	switch v := d.(type) {
	case bool:
		if v {
			return "1"
		}
		return "0"
	case string:
		switch v {
		case "true", "True":
			return "1"
		case "false", "False":
			return "0"
		}
		return v
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}
