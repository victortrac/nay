package ui

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

var ansiRegexp = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string {
	return ansiRegexp.ReplaceAllString(s, "")
}

func TestHighlightPKGBUILD_PreservesContentVerbatim(t *testing.T) {
	sample := `# Maintainer: Alice <alice@example.com>
pkgname=example-bin
pkgver=1.2.3
pkgrel=1
arch=('x86_64')
source=("https://example.com/${pkgname}-${pkgver}.tar.gz"
        'helper.sh')
sha256sums=('deadbeef' 'SKIP')

prepare() {
    local dir="${srcdir}/${pkgname}"
    if [[ "$pkgver" == "1.2.3" ]]; then
        echo "Preparing $pkgname ($# args)" # inline comment
    fi
}

package() {
    install -Dm755 "${srcdir}/bin" "${pkgdir}/usr/bin/${pkgname}"
}
`
	highlighted := highlightPKGBUILD(sample)

	if got := stripANSI(highlighted); got != sample {
		t.Fatalf("stripANSI(highlighted) != original:\ngot:\n%q\nwant:\n%q", got, sample)
	}

	checks := []struct {
		name string
		want string
	}{
		{"comment", ansiDim + "# Maintainer: Alice <alice@example.com>" + ansiReset},
		{"inline comment", ansiDim + "# inline comment" + ansiReset},
		{"var assign", ansiCyan + "pkgname" + ansiReset + "=example-bin"},
		{"func decl", ansiBlue + ansiBold + "prepare" + ansiReset + "()"},
		{"keyword", ansiMagenta + ansiBold + "if" + ansiReset},
		{"single quoted string", ansiGreen + "'x86_64'" + ansiReset},
		{"var expansion in double quotes", ansiYellow + "${pkgname}" + ansiReset},
		{"plain var in double quotes", ansiYellow + "$pkgname" + ansiReset},
		{"special var in double quotes", ansiYellow + "$#" + ansiReset},
	}

	for _, c := range checks {
		if !strings.Contains(highlighted, c.want) {
			t.Errorf("missing %s highlight %q in:\n%q", c.name, c.want, highlighted)
		}
	}

	// Ensure `==` comparison does not treat left side as an assignment.
	if strings.Contains(highlighted, ansiCyan+"pkgver"+ansiReset+"==") {
		t.Errorf("comparison should not be highlighted as assignment")
	}
}

func TestRenderInspect_ColorizesPKGBUILDAndRespectsNoColor(t *testing.T) {
	item := AuditItem{
		PackageName: "example-bin",
		Version:     "1.2.3-1",
		CommitSHA:   "abcdef123456",
		Verdict:     VerdictSafe,
		Summary:     "Clean package.",
		Diff:        "diff --git a/PKGBUILD b/PKGBUILD\n@@ -1,2 +1,2 @@\n-pkgver=1.2.2\n+pkgver=1.2.3\n",
		Files: []RepoFile{
			{
				Path:    "PKGBUILD",
				Content: "# comment\npkgname=example-bin\npackage() { echo \"$pkgname\"; }\n",
			},
		},
	}

	t.Run("color enabled", func(t *testing.T) {
		var out bytes.Buffer
		u := &UI{Out: &out, NoColor: false}
		u.RenderInspect(item)
		text := out.String()

		for _, want := range []string{
			ansiCyan + "pkgname" + ansiReset + "=example-bin",
			ansiBlue + ansiBold + "package" + ansiReset + "()",
			ansiYellow + "$pkgname" + ansiReset,
			ansiGreen + "+pkgver=1.2.3" + ansiReset,
			ansiRed + "-pkgver=1.2.2" + ansiReset,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("expected colorized token %q in output:\n%q", want, text)
			}
		}
	})

	t.Run("no color", func(t *testing.T) {
		var out bytes.Buffer
		u := &UI{Out: &out, NoColor: true}
		u.RenderInspect(item)
		text := out.String()

		if strings.Contains(text, "\033[") {
			t.Errorf("expected no ANSI codes when NoColor=true:\n%q", text)
		}
		if !strings.Contains(text, "pkgname=example-bin") {
			t.Errorf("expected PKGBUILD content in output:\n%s", text)
		}
	})
}
