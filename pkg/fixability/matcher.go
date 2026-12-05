package fixability

import (
	"fmt"

	gem "github.com/aquasecurity/go-gem-version"
	npmver "github.com/aquasecurity/go-npm-version/pkg"
	pep440 "github.com/aquasecurity/go-pep440-version"
	gv "github.com/aquasecurity/go-version/pkg/version"
	mvn "github.com/masahiro331/go-mvn-version"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// versionMatcher checks whether a concrete version satisfies a raw constraint
// expression for one ecosystem.
type versionMatcher interface {
	// matches reports whether candidateVersion satisfies constraint.
	matches(candidateVersion, constraint string) (bool, error)
}

// genericMatcher covers semver-like ecosystems (cargo, go, composer, ...) via
// aquasecurity/go-version, which is the library mandated by the lint rules.
type genericMatcher struct{}

func (genericMatcher) matches(candidateVersion, constraint string) (bool, error) {
	ver, err := gv.Parse(candidateVersion)
	if err != nil {
		return false, fmt.Errorf("version parse error (%s): %w", candidateVersion, err)
	}
	c, err := gv.NewConstraints(constraint)
	if err != nil {
		return false, fmt.Errorf("constraint parse error (%s): %w", constraint, err)
	}
	return c.Check(ver), nil
}

type npmMatcher struct{}

func (npmMatcher) matches(candidateVersion, constraint string) (bool, error) {
	ver, err := npmver.NewVersion(candidateVersion)
	if err != nil {
		return false, fmt.Errorf("npm version parse error (%s): %w", candidateVersion, err)
	}
	c, err := npmver.NewConstraints(constraint, npmver.WithPreRelease(true))
	if err != nil {
		return false, fmt.Errorf("npm constraint parse error (%s): %w", constraint, err)
	}
	return c.Check(ver), nil
}

type rubygemsMatcher struct{}

func (rubygemsMatcher) matches(candidateVersion, constraint string) (bool, error) {
	ver, err := gem.NewVersion(candidateVersion)
	if err != nil {
		return false, fmt.Errorf("gem version parse error (%s): %w", candidateVersion, err)
	}
	c, err := gem.NewConstraints(constraint)
	if err != nil {
		return false, fmt.Errorf("gem constraint parse error (%s): %w", constraint, err)
	}
	return c.Check(ver), nil
}

type pep440Matcher struct{}

func (pep440Matcher) matches(candidateVersion, constraint string) (bool, error) {
	ver, err := pep440.Parse(candidateVersion)
	if err != nil {
		return false, fmt.Errorf("pep440 version parse error (%s): %w", candidateVersion, err)
	}
	c, err := pep440.NewSpecifiers(constraint, pep440.WithPreRelease(true))
	if err != nil {
		return false, fmt.Errorf("pep440 constraint parse error (%s): %w", constraint, err)
	}
	return c.Check(ver), nil
}

type mavenMatcher struct{}

func (mavenMatcher) matches(candidateVersion, constraint string) (bool, error) {
	ver, err := mvn.NewVersion(candidateVersion)
	if err != nil {
		return false, fmt.Errorf("maven version parse error (%s): %w", candidateVersion, err)
	}
	c, err := mvn.NewComparer(constraint)
	if err != nil {
		return false, fmt.Errorf("maven constraint parse error (%s): %w", constraint, err)
	}
	return c.Check(ver), nil
}

// matcherFor returns the ecosystem-specific version matcher. Ecosystems without
// dedicated versioning rules fall back to the generic semver matcher.
func matcherFor(ecosystem ftypes.LangType) versionMatcher {
	switch ecosystem {
	case ftypes.Npm, ftypes.Yarn, ftypes.Pnpm, ftypes.Bun, ftypes.NodePkg, ftypes.JavaScript:
		return npmMatcher{}
	case ftypes.Bundler, ftypes.GemSpec, ftypes.Cocoapods:
		return rubygemsMatcher{}
	case ftypes.Pip, ftypes.Pipenv, ftypes.Poetry, ftypes.PythonPkg, ftypes.Uv, ftypes.PyLock:
		return pep440Matcher{}
	case ftypes.Jar, ftypes.Pom, ftypes.Gradle, ftypes.Sbt:
		return mavenMatcher{}
	default:
		// Cargo, Go, Composer, NuGet, Pub, Hex, Conan, Swift, Julia, ...
		return genericMatcher{}
	}
}
