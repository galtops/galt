package diagrams

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"strings"
)

// ThemePalette defines cohesive colors for SVG and pure-Go PNG diagram rendering.
type ThemePalette struct {
	Name        string
	Background  color.RGBA
	ZoneFill    color.RGBA
	ZoneBorder  color.RGBA
	NodeFill    color.RGBA
	NodeAltFill color.RGBA
	NodeBorder  color.RGBA
	HeaderFill  color.RGBA
	HeaderText  color.RGBA
	TextPrimary color.RGBA
	TextMuted   color.RGBA
	EdgeStroke  color.RGBA
	Accent      color.RGBA
	NoteFill    color.RGBA
	NoteBorder  color.RGBA
}

// PaletteForTheme returns the deterministic color scheme for "dark", "light", or "neutral".
func PaletteForTheme(theme string) ThemePalette {
	switch theme {
	case "dark":
		return ThemePalette{
			Name:        "dark",
			Background:  color.RGBA{R: 15, G: 23, B: 42, A: 255},   // #0f172a
			ZoneFill:    color.RGBA{R: 30, G: 41, B: 59, A: 255},   // #1e293b
			ZoneBorder:  color.RGBA{R: 71, G: 85, B: 105, A: 255},  // #475569
			NodeFill:    color.RGBA{R: 30, G: 58, B: 95, A: 255},   // #1e3a5f
			NodeAltFill: color.RGBA{R: 39, G: 39, B: 68, A: 255},   // #272744
			NodeBorder:  color.RGBA{R: 96, G: 165, B: 250, A: 255}, // #60a5fa
			HeaderFill:  color.RGBA{R: 37, G: 99, B: 235, A: 255},  // #2563eb
			HeaderText:  color.RGBA{R: 248, G: 250, B: 252, A: 255},
			TextPrimary: color.RGBA{R: 241, G: 245, B: 249, A: 255}, // #f1f5f9
			TextMuted:   color.RGBA{R: 148, G: 163, B: 184, A: 255}, // #94a3b8
			EdgeStroke:  color.RGBA{R: 125, G: 211, B: 252, A: 255}, // #7dd3fc
			Accent:      color.RGBA{R: 56, G: 189, B: 248, A: 255},  // #38bdf8
			NoteFill:    color.RGBA{R: 66, G: 54, B: 28, A: 255},
			NoteBorder:  color.RGBA{R: 234, G: 179, B: 8, A: 255},
		}
	case "neutral":
		return ThemePalette{
			Name:        "neutral",
			Background:  color.RGBA{R: 250, G: 250, B: 250, A: 255},
			ZoneFill:    color.RGBA{R: 240, G: 240, B: 242, A: 255},
			ZoneBorder:  color.RGBA{R: 160, G: 160, B: 168, A: 255},
			NodeFill:    color.RGBA{R: 255, G: 255, B: 255, A: 255},
			NodeAltFill: color.RGBA{R: 245, G: 245, B: 247, A: 255},
			NodeBorder:  color.RGBA{R: 82, G: 82, B: 91, A: 255},
			HeaderFill:  color.RGBA{R: 63, G: 63, B: 70, A: 255},
			HeaderText:  color.RGBA{R: 255, G: 255, B: 255, A: 255},
			TextPrimary: color.RGBA{R: 24, G: 24, B: 27, A: 255},
			TextMuted:   color.RGBA{R: 100, G: 100, B: 110, A: 255},
			EdgeStroke:  color.RGBA{R: 63, G: 63, B: 70, A: 255},
			Accent:      color.RGBA{R: 82, G: 82, B: 91, A: 255},
			NoteFill:    color.RGBA{R: 254, G: 249, B: 195, A: 255},
			NoteBorder:  color.RGBA{R: 161, G: 98, B: 7, A: 255},
		}
	default: // "light"
		return ThemePalette{
			Name:        "light",
			Background:  color.RGBA{R: 248, G: 250, B: 252, A: 255}, // #f8fafc
			ZoneFill:    color.RGBA{R: 238, G: 244, B: 251, A: 255}, // #eef4fb
			ZoneBorder:  color.RGBA{R: 148, G: 163, B: 184, A: 255}, // #94a3b8
			NodeFill:    color.RGBA{R: 255, G: 255, B: 255, A: 255}, // #ffffff
			NodeAltFill: color.RGBA{R: 240, G: 249, B: 255, A: 255}, // #f0f9ff
			NodeBorder:  color.RGBA{R: 37, G: 99, B: 235, A: 255},   // #2563eb
			HeaderFill:  color.RGBA{R: 30, G: 64, B: 175, A: 255},   // #1e40af
			HeaderText:  color.RGBA{R: 255, G: 255, B: 255, A: 255},
			TextPrimary: color.RGBA{R: 15, G: 23, B: 42, A: 255},    // #0f172a
			TextMuted:   color.RGBA{R: 71, G: 85, B: 105, A: 255},   // #475569
			EdgeStroke:  color.RGBA{R: 30, G: 64, B: 175, A: 255},   // #1e40af
			Accent:      color.RGBA{R: 2, G: 132, B: 199, A: 255},   // #0284c7
			NoteFill:    color.RGBA{R: 254, G: 249, B: 195, A: 255}, // #fef9c3
			NoteBorder:  color.RGBA{R: 202, G: 138, B: 4, A: 255},
		}
	}
}

type drawScene struct {
	Width     int
	Height    int
	Title     string
	Palette   ThemePalette
	Rects     []sceneRect
	Lines     []sceneLine
	Diamonds  []sceneDiamond
	Cylinders []sceneCylinder
	Texts     []sceneText
}

type sceneRect struct {
	X, Y, W, H int
	Fill       color.RGBA
	Stroke     color.RGBA
	Dashed     bool
	HeaderH    int
	HeaderFill color.RGBA
}

type sceneDiamond struct {
	X, Y, W, H int
	Fill       color.RGBA
	Stroke     color.RGBA
}

type sceneCylinder struct {
	X, Y, W, H int
	Fill       color.RGBA
	Stroke     color.RGBA
}

type sceneLine struct {
	X1, Y1, X2, Y2 int
	Stroke         color.RGBA
	Dashed         bool
	ArrowEnd       bool
	ArrowStart     bool
}

type sceneText struct {
	X, Y     int
	Text     string
	Color    color.RGBA
	Centered bool
	Scale    int
}

// rasterizeScenePNG renders a deterministic drawScene into a pure-Go PNG byte
// slice (CGO_ENABLED=0, zero external libraries or system fonts required).
func rasterizeScenePNG(sc drawScene, scale float64) ([]byte, error) {
	mult := 1
	if scale >= 1.75 {
		mult = 2
	}
	w := max(160, sc.Width*mult)
	h := max(100, sc.Height*mult)
	if w > 4096 {
		w = 4096
	}
	if h > 4096 {
		h = 4096
	}

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), &image.Uniform{C: sc.Palette.Background}, image.Point{}, draw.Src)

	for _, r := range sc.Rects {
		rx, ry, rw, rh := r.X*mult, r.Y*mult, r.W*mult, r.H*mult
		fillRect(img, rx, ry, rw, rh, r.Fill)
		if r.HeaderH > 0 {
			fillRect(img, rx, ry, rw, min(rh, r.HeaderH*mult), r.HeaderFill)
		}
		strokeRect(img, rx, ry, rw, rh, max(1, mult), r.Stroke, r.Dashed)
	}

	for _, cyl := range sc.Cylinders {
		cx, cy, cw, ch := cyl.X*mult, cyl.Y*mult, cyl.W*mult, cyl.H*mult
		fillRect(img, cx, cy+6*mult, cw, max(4, ch-6*mult), cyl.Fill)
		strokeRect(img, cx, cy, cw, ch, max(1, mult), cyl.Stroke, false)
		strokeLine(img, cx, cy+10*mult, cx+cw, cy+10*mult, max(1, mult), cyl.Stroke, false)
	}

	for _, d := range sc.Diamonds {
		dx, dy, dw, dh := d.X*mult, d.Y*mult, d.W*mult, d.H*mult
		mx, my := dx+dw/2, dy+dh/2
		fillDiamond(img, dx, dy, dw, dh, d.Fill)
		strokeLine(img, mx, dy, dx+dw, my, max(1, mult), d.Stroke, false)
		strokeLine(img, dx+dw, my, mx, dy+dh, max(1, mult), d.Stroke, false)
		strokeLine(img, mx, dy+dh, dx, my, max(1, mult), d.Stroke, false)
		strokeLine(img, dx, my, mx, dy, max(1, mult), d.Stroke, false)
	}

	for _, ln := range sc.Lines {
		x1, y1, x2, y2 := ln.X1*mult, ln.Y1*mult, ln.X2*mult, ln.Y2*mult
		strokeLine(img, x1, y1, x2, y2, max(1, mult), ln.Stroke, ln.Dashed)
		if ln.ArrowEnd {
			drawArrowHead(img, x1, y1, x2, y2, 7*mult, ln.Stroke)
		}
		if ln.ArrowStart {
			drawArrowHead(img, x2, y2, x1, y1, 7*mult, ln.Stroke)
		}
	}

	for _, t := range sc.Texts {
		normText := normalizeBitmapText(t.Text)
		ts := max(1, t.Scale) * mult
		tx := t.X * mult
		ty := t.Y * mult
		if t.Centered {
			glyphW := 6 * ts
			tx -= (len(normText) * glyphW) / 2
		}
		drawBitmapString(img, tx, ty-4*ts, normText, ts, t.Color)
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func fillRect(img *image.RGBA, x, y, w, h int, c color.RGBA) {
	if c.A == 0 || w <= 0 || h <= 0 {
		return
	}
	r := image.Rect(x, y, x+w, y+h).Intersect(img.Bounds())
	if r.Empty() {
		return
	}
	draw.Draw(img, r, &image.Uniform{C: c}, image.Point{}, draw.Src)
}

func fillDiamond(img *image.RGBA, x, y, w, h int, c color.RGBA) {
	if c.A == 0 || w <= 0 || h <= 0 {
		return
	}
	my := y + h/2
	for py := y; py <= y+h; py++ {
		var frac float64
		if py <= my {
			frac = float64(py-y) / math.Max(1, float64(h/2))
		} else {
			frac = float64(y+h-py) / math.Max(1, float64(h/2))
		}
		halfW := int(float64(w/2) * frac)
		cx := x + w/2
		fillRect(img, cx-halfW, py, halfW*2, 1, c)
	}
}

func strokeRect(img *image.RGBA, x, y, w, h, thick int, c color.RGBA, dashed bool) {
	strokeLine(img, x, y, x+w, y, thick, c, dashed)
	strokeLine(img, x+w, y, x+w, y+h, thick, c, dashed)
	strokeLine(img, x+w, y+h, x, y+h, thick, c, dashed)
	strokeLine(img, x, y+h, x, y, thick, c, dashed)
}

func strokeLine(img *image.RGBA, x1, y1, x2, y2, thick int, c color.RGBA, dashed bool) {
	dx := math.Abs(float64(x2 - x1))
	dy := math.Abs(float64(y2 - y1))
	steps := int(math.Max(dx, dy))
	if steps == 0 {
		setThickPixel(img, x1, y1, thick, c)
		return
	}
	for i := 0; i <= steps; i++ {
		if dashed && (i/6)%2 == 1 {
			continue
		}
		px := x1 + int(math.Round(float64(x2-x1)*float64(i)/float64(steps)))
		py := y1 + int(math.Round(float64(y2-y1)*float64(i)/float64(steps)))
		setThickPixel(img, px, py, thick, c)
	}
}

func drawArrowHead(img *image.RGBA, x1, y1, x2, y2, size int, c color.RGBA) {
	angle := math.Atan2(float64(y2-y1), float64(x2-x1))
	spread := 0.48
	lx := x2 - int(float64(size)*math.Cos(angle-spread))
	ly := y2 - int(float64(size)*math.Sin(angle-spread))
	rx := x2 - int(float64(size)*math.Cos(angle+spread))
	ry := y2 - int(float64(size)*math.Sin(angle+spread))
	strokeLine(img, x2, y2, lx, ly, max(1, size/4), c, false)
	strokeLine(img, x2, y2, rx, ry, max(1, size/4), c, false)
	strokeLine(img, lx, ly, rx, ry, max(1, size/4), c, false)
}

func setThickPixel(img *image.RGBA, x, y, thick int, c color.RGBA) {
	b := img.Bounds()
	half := thick / 2
	for dy := -half; dy <= half; dy++ {
		for dx := -half; dx <= half; dx++ {
			px, py := x+dx, y+dy
			if px >= b.Min.X && px < b.Max.X && py >= b.Min.Y && py < b.Max.Y {
				img.SetRGBA(px, py, c)
			}
		}
	}
}

func normalizeBitmapText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 32 && r <= 126 || r == '\n' {
			b.WriteRune(r)
			continue
		}
		switch r {
		case '→', '⟶', '➜', '➔':
			b.WriteString("->")
		case '←', '⟵':
			b.WriteString("<-")
		case '↔', '⟷':
			b.WriteString("<->")
		case '⇒', '⟹':
			b.WriteString("=>")
		case '—', '–', '−', '‒':
			b.WriteByte('-')
		case '“', '”', '«', '»':
			b.WriteByte('"')
		case '‘', '’', '´':
			b.WriteByte('\'')
		case '…':
			b.WriteString("...")
		case '•', '·':
			b.WriteByte('*')
		case '×':
			b.WriteByte('x')
		case '✓', '✔':
			b.WriteString("OK")
		case '✗', '✘':
			b.WriteByte('X')
		case '\t':
			b.WriteByte(' ')
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// Compact zero-CGO 5x7 printable ASCII bitmap font (32..126) so PNG renders
// display crisp, legible node labels, CIDR blocks, and API routes offline.
func drawBitmapString(img *image.RGBA, x, y int, s string, scale int, c color.RGBA) {
	s = normalizeBitmapText(s)
	if scale < 1 {
		scale = 1
	}
	cx := x
	for _, r := range s {
		if r == '\n' {
			y += 9 * scale
			cx = x
			continue
		}
		glyph := ascii5x7Glyph(r)
		for row := 0; row < 7; row++ {
			rowBits := glyph[row]
			for col := 0; col < 5; col++ {
				if (rowBits>>(4-col))&1 == 1 {
					fillRect(img, cx+col*scale, y+row*scale, scale, scale, c)
				}
			}
		}
		cx += 6 * scale
	}
}

func ascii5x7Glyph(r rune) [7]uint8 {
	if r >= 'a' && r <= 'z' {
		if g, ok := glyphTable5x7[r]; ok {
			return g
		}
		r = r - 'a' + 'A'
	}
	if g, ok := glyphTable5x7[r]; ok {
		return g
	}
	return [7]uint8{0x1F, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1F}
}

var glyphTable5x7 = map[rune][7]uint8{
	' ':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	'!':  {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04},
	'"':  {0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00},
	'#':  {0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00},
	'$':  {0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04},
	'%':  {0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03},
	'&':  {0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D},
	'\'': {0x04, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00},
	'(':  {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')':  {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'*':  {0x00, 0x04, 0x15, 0x0E, 0x15, 0x04, 0x00},
	'+':  {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00},
	',':  {0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08},
	'-':  {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	'.':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04},
	'/':  {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10},
	'0':  {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1':  {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2':  {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F},
	'3':  {0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E},
	'4':  {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5':  {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6':  {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7':  {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8':  {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9':  {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	':':  {0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00},
	';':  {0x00, 0x04, 0x00, 0x00, 0x04, 0x04, 0x08},
	'<':  {0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02},
	'=':  {0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00},
	'>':  {0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08},
	'?':  {0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04},
	'@':  {0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E},
	'A':  {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B':  {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C':  {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D':  {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E':  {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F':  {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G':  {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H':  {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I':  {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J':  {0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C},
	'K':  {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L':  {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M':  {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N':  {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O':  {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P':  {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q':  {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R':  {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S':  {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T':  {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U':  {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V':  {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W':  {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X':  {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y':  {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z':  {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	'[':  {0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E},
	'\\': {0x10, 0x08, 0x08, 0x04, 0x02, 0x02, 0x01},
	']':  {0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E},
	'^':  {0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00},
	'_':  {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F},
	'{':  {0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02},
	'|':  {0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'}':  {0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08},
	'~':  {0x00, 0x00, 0x08, 0x15, 0x02, 0x00, 0x00},
}
