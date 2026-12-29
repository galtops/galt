package brand

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrInvalidSemVer indicates a version string that violates Semantic Versioning 2.0.0.
var ErrInvalidSemVer = errors.New("invalid semantic version")

// ErrVersionFloorUnsatisfied indicates the running Galt binary is older than a
// Cartridge's required runtime.min_galt_version floor under SemVer 2.0.0 precedence.
var ErrVersionFloorUnsatisfied = errors.New("galt version below cartridge min_galt_version floor")

// SemVer represents a parsed Semantic Versioning 2.0.0 version.
type SemVer struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
	Build      string
}

// String formats SemVer in canonical SemVer 2.0.0 syntax (without leading "v").
func (v SemVer) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Prerelease != "" {
		b.WriteByte('-')
		b.WriteString(v.Prerelease)
	}
	if v.Build != "" {
		b.WriteByte('+')
		b.WriteString(v.Build)
	}
	return b.String()
}

// CoreString returns "MAJOR.MINOR.PATCH" without prerelease or build metadata.
func (v SemVer) CoreString() string {
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

// IsPrerelease reports whether the version carries a SemVer prerelease suffix (e.g. "-dev" or "-rc.1").
func (v SemVer) IsPrerelease() bool {
	return v.Prerelease != ""
}

// SameCore reports whether v and other share identical (Major, Minor, Patch) numbers.
func (v SemVer) SameCore(other SemVer) bool {
	return v.Major == other.Major && v.Minor == other.Minor && v.Patch == other.Patch
}

// ParseSemVer parses a Semantic Versioning 2.0.0 string, leniently stripping a
// single optional leading "v" (e.g. "v0.2.0" -> 0.2.0) while strictly enforcing
// numeric core rules, non-leading-zero numeric identifiers, and [0-9A-Za-z-]
// dot-separated prerelease and build metadata identifiers.
func ParseSemVer(raw string) (SemVer, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return SemVer{}, fmt.Errorf("%w: empty version", ErrInvalidSemVer)
	}
	s = strings.TrimPrefix(s, "v")
	if s == "" {
		return SemVer{}, fmt.Errorf("%w: %q", ErrInvalidSemVer, raw)
	}

	var buildMeta string
	if plusIdx := strings.IndexByte(s, '+'); plusIdx >= 0 {
		buildMeta = s[plusIdx+1:]
		s = s[:plusIdx]
		if err := validateDotIdentifiers(buildMeta, false); err != nil {
			return SemVer{}, fmt.Errorf("%w %q (build metadata): %v", ErrInvalidSemVer, raw, err)
		}
	}

	var prerelease string
	if dashIdx := strings.IndexByte(s, '-'); dashIdx >= 0 {
		prerelease = s[dashIdx+1:]
		s = s[:dashIdx]
		if err := validateDotIdentifiers(prerelease, true); err != nil {
			return SemVer{}, fmt.Errorf("%w %q (prerelease): %v", ErrInvalidSemVer, raw, err)
		}
	}

	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return SemVer{}, fmt.Errorf("%w %q: expected MAJOR.MINOR.PATCH", ErrInvalidSemVer, raw)
	}
	maj, err := parseStrictNonNegInt(parts[0])
	if err != nil {
		return SemVer{}, fmt.Errorf("%w %q (major): %v", ErrInvalidSemVer, raw, err)
	}
	min, err := parseStrictNonNegInt(parts[1])
	if err != nil {
		return SemVer{}, fmt.Errorf("%w %q (minor): %v", ErrInvalidSemVer, raw, err)
	}
	pat, err := parseStrictNonNegInt(parts[2])
	if err != nil {
		return SemVer{}, fmt.Errorf("%w %q (patch): %v", ErrInvalidSemVer, raw, err)
	}

	return SemVer{
		Major:      maj,
		Minor:      min,
		Patch:      pat,
		Prerelease: prerelease,
		Build:      buildMeta,
	}, nil
}

// CompareSemVer compares two parsed SemVer values strictly according to SemVer 2.0.0 §11:
//   - Major, Minor, Patch compared numerically.
//   - Normal version > prerelease version with equal (Major, Minor, Patch)
//     (e.g. 0.3.0-dev < 0.3.0-rc.1 < 0.3.0).
//   - Prerelease dot-separated identifiers compared left-to-right: numeric < alphanumeric,
//     numeric identifiers compared as integers (rc.2 < rc.10), alphanumeric ASCII lexically,
//     and shorter prefix < longer identifier list.
//   - Build metadata (+...) is ignored for version precedence.
func CompareSemVer(a, b SemVer) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	if a.Prerelease == "" && b.Prerelease == "" {
		return 0
	}
	if a.Prerelease == "" {
		return 1
	}
	if b.Prerelease == "" {
		return -1
	}

	aParts := strings.Split(a.Prerelease, ".")
	bParts := strings.Split(b.Prerelease, ".")
	limit := len(aParts)
	if len(bParts) < limit {
		limit = len(bParts)
	}
	for i := 0; i < limit; i++ {
		ap, bp := aParts[i], bParts[i]
		if ap == bp {
			continue
		}
		aNum, aIsNum := isDigitsOnly(ap)
		bNum, bIsNum := isDigitsOnly(bp)
		switch {
		case aIsNum && bIsNum:
			if c := cmpNumericStrings(aNum, bNum); c != 0 {
				return c
			}
		case aIsNum && !bIsNum:
			return -1
		case !aIsNum && bIsNum:
			return 1
		default:
			if ap < bp {
				return -1
			}
			return 1
		}
	}
	return cmpInt(len(aParts), len(bParts))
}

// CheckMinGaltVersion verifies whether binaryVersion satisfies a Cartridge's
// runtime.min_galt_version floor under true SemVer 2.0.0 precedence.
//
// When allowPrereleaseFloor is true, a prerelease binary sharing the exact same
// (Major, Minor, Patch) core as minRequired (for example, dogfooding 0.3.0-dev
// against a Cartridge declaring min_galt_version: "0.3.0") is permitted with a
// non-empty diagnostic warning string for stderr. Lower core versions (such as
// 0.2.0-dev vs 0.3.0) always fail closed regardless of allowPrereleaseFloor.
func CheckMinGaltVersion(binaryVersion string, minRequired string, allowPrereleaseFloor bool) (string, error) {
	trimmedFloor := strings.TrimSpace(minRequired)
	if trimmedFloor == "" {
		return "", nil
	}
	floorSV, err := ParseSemVer(trimmedFloor)
	if err != nil {
		return "", fmt.Errorf("invalid min_galt_version %q: %w", minRequired, err)
	}
	trimmedBin := strings.TrimSpace(binaryVersion)
	if trimmedBin == "" {
		trimmedBin = EffectiveVersion()
	}
	binSV, err := ParseSemVer(trimmedBin)
	if err != nil {
		return "", fmt.Errorf("invalid running %s binary version %q: %w", AppName, trimmedBin, err)
	}

	if CompareSemVer(binSV, floorSV) >= 0 {
		return "", nil
	}
	if allowPrereleaseFloor && binSV.IsPrerelease() && binSV.SameCore(floorSV) {
		warn := fmt.Sprintf(
			"warning: allowing prerelease %s %s to load cartridge requiring min_galt_version %s (--allow-prerelease-floor)",
			AppName, binSV.String(), floorSV.String(),
		)
		return warn, nil
	}
	if binSV.IsPrerelease() && binSV.SameCore(floorSV) {
		return "", fmt.Errorf(
			"%w: cartridge requires %s >= %s (running prerelease %s; upgrade %s, use a prerelease floor like %q, or pass --allow-prerelease-floor for local dogfooding)",
			ErrVersionFloorUnsatisfied, AppName, floorSV.String(), binSV.String(), AppName, floorSV.CoreString()+"-rc.1",
		)
	}
	return "", fmt.Errorf(
		"%w: cartridge requires %s >= %s (running %s; upgrade %s)",
		ErrVersionFloorUnsatisfied, AppName, floorSV.String(), binSV.String(), AppName,
	)
}

func parseStrictNonNegInt(s string) (int, error) {
	if s == "" {
		return 0, errors.New("empty numeric identifier")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("leading zero not allowed in %q", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit in %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("integer overflow in %q", s)
	}
	return n, nil
}

func validateDotIdentifiers(s string, rejectNumericLeadingZero bool) error {
	if s == "" {
		return errors.New("empty identifier section")
	}
	parts := strings.Split(s, ".")
	for _, p := range parts {
		if p == "" {
			return errors.New("empty dot-separated identifier")
		}
		allDigits := true
		for i := 0; i < len(p); i++ {
			c := p[i]
			isDigit := c >= '0' && c <= '9'
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isDigit && !isAlpha && c != '-' {
				return fmt.Errorf("illegal character %q in identifier %q", c, p)
			}
			if !isDigit {
				allDigits = false
			}
		}
		if rejectNumericLeadingZero && allDigits && len(p) > 1 && p[0] == '0' {
			return fmt.Errorf("numeric prerelease identifier %q must not have leading zero", p)
		}
	}
	return nil
}

func isDigitsOnly(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return "", false
		}
	}
	return s, true
}

// cmpNumericStrings compares two non-empty, leading-zero-free ASCII digit strings
// of arbitrary length without overflowing 64-bit integers (e.g. Go pseudo-version timestamps).
func cmpNumericStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmpInt(len(a), len(b))
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
