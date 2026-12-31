package nuget

import (
	"regexp"
	"strings"

	"github.com/Pirikara/Ravel/internal/model"
)

func (p *projectInputs) staticTargetFrameworks(dir, root string) []string {
	if p.scopeUnsupported || p.props["targetframework"] != "" || p.propertyEvidence["targetframeworks"].InputPath == "" {
		return nil
	}
	for _, flag := range []string{"importdirectorybuildprops", "importdirectorypackagesprops"} {
		if value := p.props[flag]; value != "" && !strings.EqualFold(value, "true") {
			return nil
		}
	}
	for _, override := range []string{"directorybuildpropspath", "directorybuildtargetspath", "directorypackagespropspath"} {
		if p.props[override] != "" {
			return nil
		}
	}
	raw := p.props["targetframeworks"]
	if count := strings.Count(raw, ";"); count == 0 || count >= 32 {
		return nil
	}
	if path, err := nearestProps(dir, root, "Directory.Build.targets"); err != nil || path != "" {
		return nil
	}
	targets := strings.Split(raw, ";")
	seen := map[string]bool{}
	for i, tfm := range targets {
		tfm = strings.TrimSpace(tfm)
		key := strings.ToLower(tfm)
		if !configTFM.MatchString(tfm) || seen[key] {
			return nil
		}
		targets[i] = tfm
		seen[key] = true
	}
	return targets
}

type projectVersionScope struct {
	framework string
	version   *declaration
	matches   int
}

func (p *projectInputs) centralVersionScopes(ref declaration, versions []declaration, targets []string) ([]projectVersionScope, bool) {
	work := len(targets) * (len(versions) + 1)
	if work == 0 || work > maxProjectItems-p.scopeComparisons {
		return nil, false
	}
	conditional := ref.condition != ""
	for _, version := range versions {
		conditional = conditional || version.condition != ""
	}
	if !conditional {
		return nil, false
	}
	p.scopeComparisons += work
	var scopes []projectVersionScope
	for _, tfm := range targets {
		applies, known := p.projectCondition(ref.condition, tfm)
		if !known {
			return nil, false
		}
		if !applies {
			continue
		}
		scope := projectVersionScope{framework: tfm}
		for i := range versions {
			active, known := p.projectCondition(versions[i].condition, tfm)
			if !known {
				return nil, false
			}
			if active {
				scope.matches++
				scope.version = &versions[i]
			}
		}
		if scope.matches != 1 {
			scope.version = nil
		}
		scopes = append(scopes, scope)
	}
	return scopes, true
}

func (p *projectInputs) targetScopeEvidence(ref declaration, versions []declaration) []model.Evidence {
	seen := map[string]bool{"targetframework": true, "targetframeworks": true}
	evidence := []model.Evidence{p.propertyEvidence["targetframeworks"]}
	add := func(condition string) {
		for _, match := range projectProperty.FindAllStringSubmatch(condition, -1) {
			name := strings.ToLower(match[1])
			if !seen[name] {
				evidence = append(evidence, p.propertyEvidence[name])
				seen[name] = true
			}
		}
	}
	add(ref.condition)
	for _, version := range versions {
		add(version.condition)
	}
	return evidence
}

var msbuildLiteral = regexp.MustCompile(`^[A-Za-z0-9._+-]{0,128}$`)

// Project conditions are retained verbatim. Evaluate only quoted equalities
// and inequalities combined with And, Or and parentheses, using literal
// properties from the declared files. Any other grammar stays symbolic.
func (p *projectInputs) projectCondition(condition, tfm string) (bool, bool) {
	if condition == "" {
		return true, true
	}
	applies := true
	for _, clause := range strings.Split(condition, " && ") {
		raw, ok := strings.CutPrefix(clause, "msbuild=")
		if !ok {
			return false, false
		}
		parser := projectConditionParser{remaining: raw, project: p, framework: tfm}
		value, ok := parser.or(0)
		if !ok || strings.TrimSpace(parser.remaining) != "" {
			return false, false
		}
		applies = applies && value
	}
	return applies, true
}

type projectConditionParser struct {
	remaining string
	project   *projectInputs
	framework string
}

func (p *projectConditionParser) consume(token string) bool {
	p.remaining = strings.TrimLeft(p.remaining, " \t\r\n")
	if len(p.remaining) < len(token) || !strings.EqualFold(p.remaining[:len(token)], token) {
		return false
	}
	p.remaining = p.remaining[len(token):]
	return true
}

func (p *projectConditionParser) or(depth int) (bool, bool) {
	result, ok := p.and(depth)
	for ok && p.consume("Or") {
		next, valid := p.and(depth)
		result, ok = result || next, valid
	}
	return result, ok
}

func (p *projectConditionParser) and(depth int) (bool, bool) {
	result, ok := p.operand(depth)
	for ok && p.consume("And") {
		next, valid := p.operand(depth)
		result, ok = result && next, valid
	}
	return result, ok
}

func (p *projectConditionParser) operand(depth int) (bool, bool) {
	if p.consume("(") {
		if depth >= 16 {
			return false, false
		}
		value, ok := p.or(depth + 1)
		return value, ok && p.consume(")")
	}
	left, ok := p.value()
	if !ok {
		return false, false
	}
	equality := p.consume("==")
	if !equality && !p.consume("!=") {
		return false, false
	}
	right, ok := p.value()
	return strings.EqualFold(left, right) == equality, ok
}

func (p *projectConditionParser) value() (string, bool) {
	if !p.consume("'") {
		return "", false
	}
	value, rest, ok := strings.Cut(p.remaining, "'")
	if !ok {
		return "", false
	}
	p.remaining = rest
	if match := projectProperty.FindStringSubmatch(value); len(match) != 0 && match[0] == value {
		key := strings.ToLower(match[1])
		if key == "targetframework" {
			return p.framework, true
		}
		if p.project.propertyEvidence[key].InputPath == "" {
			return "", false
		}
		value = p.project.props[key]
	}
	return value, msbuildLiteral.MatchString(value)
}
