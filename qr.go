package main

import (
	"errors"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"

	"github.com/makiuchi-d/gozxing"
	multiqr "github.com/makiuchi-d/gozxing/multi/qrcode"
	"github.com/makiuchi-d/gozxing/qrcode"
	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/webp"
)

// gray is a simple 8-bit luminance buffer used for the preprocessing passes.
type gray struct {
	w, h int
	p    []byte
}

func toGray(img image.Image) *gray {
	b := img.Bounds()
	g := &gray{w: b.Dx(), h: b.Dy(), p: make([]byte, b.Dx()*b.Dy())}
	i := 0
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, gg, bb, a := img.At(x, y).RGBA()
			l := (r + 2*gg + bb) / 4 // 0..65535
			l = (l*a + (0xffff-a)*0xffff) / 0xffff
			g.p[i] = byte(l >> 8)
			i++
		}
	}
	return g
}

// resize with box filter when shrinking and bilinear when enlarging.
func (g *gray) resize(w, h int) *gray {
	out := &gray{w: w, h: h, p: make([]byte, w*h)}
	if w <= g.w {
		fx, fy := float64(g.w)/float64(w), float64(g.h)/float64(h)
		for y := 0; y < h; y++ {
			y0, y1 := int(float64(y)*fy), int(float64(y+1)*fy)
			if y1 <= y0 {
				y1 = y0 + 1
			}
			for x := 0; x < w; x++ {
				x0, x1 := int(float64(x)*fx), int(float64(x+1)*fx)
				if x1 <= x0 {
					x1 = x0 + 1
				}
				var s, n int
				for yy := y0; yy < y1 && yy < g.h; yy++ {
					row := g.p[yy*g.w:]
					for xx := x0; xx < x1 && xx < g.w; xx++ {
						s += int(row[xx])
						n++
					}
				}
				out.p[y*w+x] = byte(s / n)
			}
		}
		return out
	}
	for y := 0; y < h; y++ {
		sy := (float64(y)+0.5)*float64(g.h)/float64(h) - 0.5
		y0 := clamp(int(sy), 0, g.h-1)
		y1 := clamp(y0+1, 0, g.h-1)
		ty := sy - float64(int(sy))
		if sy < 0 {
			ty = 0
		}
		for x := 0; x < w; x++ {
			sx := (float64(x)+0.5)*float64(g.w)/float64(w) - 0.5
			x0 := clamp(int(sx), 0, g.w-1)
			x1 := clamp(x0+1, 0, g.w-1)
			tx := sx - float64(int(sx))
			if sx < 0 {
				tx = 0
			}
			a := float64(g.p[y0*g.w+x0])*(1-tx) + float64(g.p[y0*g.w+x1])*tx
			b := float64(g.p[y1*g.w+x0])*(1-tx) + float64(g.p[y1*g.w+x1])*tx
			out.p[y*w+x] = byte(a*(1-ty) + b*ty + 0.5)
		}
	}
	return out
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (g *gray) scaleTo(maxSide int) *gray {
	side := g.w
	if g.h > side {
		side = g.h
	}
	if side == maxSide {
		return g
	}
	f := float64(maxSide) / float64(side)
	w, h := int(float64(g.w)*f), int(float64(g.h)*f)
	if w < 1 || h < 1 {
		return g
	}
	return g.resize(w, h)
}

// blur3 is a 3x3 box blur; it removes the moiré you get photographing screens.
func (g *gray) blur3() *gray {
	out := &gray{w: g.w, h: g.h, p: make([]byte, len(g.p))}
	for y := 0; y < g.h; y++ {
		for x := 0; x < g.w; x++ {
			var s, n int
			for dy := -1; dy <= 1; dy++ {
				yy := y + dy
				if yy < 0 || yy >= g.h {
					continue
				}
				for dx := -1; dx <= 1; dx++ {
					xx := x + dx
					if xx < 0 || xx >= g.w {
						continue
					}
					s += int(g.p[yy*g.w+xx])
					n++
				}
			}
			out.p[y*g.w+x] = byte(s / n)
		}
	}
	return out
}

// stretch maps the 2nd..98th percentile range onto 0..255 (auto contrast).
func (g *gray) stretch() *gray {
	var hist [256]int
	for _, v := range g.p {
		hist[v]++
	}
	n := len(g.p)
	lo, hi, acc := 0, 255, 0
	for i := 0; i < 256; i++ {
		acc += hist[i]
		if acc > n/50 {
			lo = i
			break
		}
	}
	acc = 0
	for i := 255; i >= 0; i-- {
		acc += hist[i]
		if acc > n/50 {
			hi = i
			break
		}
	}
	if hi-lo < 10 {
		return g
	}
	out := &gray{w: g.w, h: g.h, p: make([]byte, len(g.p))}
	for i, v := range g.p {
		out.p[i] = byte(clamp((int(v)-lo)*255/(hi-lo), 0, 255))
	}
	return out
}

// sharpen applies an unsharp mask, which helps with out-of-focus photos.
func (g *gray) sharpen(amount int) *gray {
	bl := g.blur3().blur3()
	out := &gray{w: g.w, h: g.h, p: make([]byte, len(g.p))}
	for i, v := range g.p {
		out.p[i] = byte(clamp(int(v)+(int(v)-int(bl.p[i]))*amount/2, 0, 255))
	}
	return out
}

// threshold binarizes each pixel against the mean of a large window around it
// (via an integral image), which copes with uneven lighting and glare.
func (g *gray) threshold(radius, bias int) *gray {
	w, h := g.w, g.h
	integ := make([]int, (w+1)*(h+1))
	for y := 0; y < h; y++ {
		row := 0
		for x := 0; x < w; x++ {
			row += int(g.p[y*w+x])
			integ[(y+1)*(w+1)+x+1] = integ[y*(w+1)+x+1] + row
		}
	}
	out := &gray{w: w, h: h, p: make([]byte, len(g.p))}
	for y := 0; y < h; y++ {
		y0, y1 := clamp(y-radius, 0, h), clamp(y+radius+1, 0, h)
		for x := 0; x < w; x++ {
			x0, x1 := clamp(x-radius, 0, w), clamp(x+radius+1, 0, w)
			sum := integ[y1*(w+1)+x1] - integ[y0*(w+1)+x1] - integ[y1*(w+1)+x0] + integ[y0*(w+1)+x0]
			mean := sum / ((y1 - y0) * (x1 - x0))
			if int(g.p[y*w+x]) < mean-bias {
				out.p[y*w+x] = 0
			} else {
				out.p[y*w+x] = 255
			}
		}
	}
	return out
}

func (g *gray) crop(x0, y0, w, h int) *gray {
	out := &gray{w: w, h: h, p: make([]byte, w*h)}
	for y := 0; y < h; y++ {
		copy(out.p[y*w:(y+1)*w], g.p[(y0+y)*g.w+x0:(y0+y)*g.w+x0+w])
	}
	return out
}

func (g *gray) source() gozxing.LuminanceSource {
	pix := make([]int, len(g.p))
	for i, v := range g.p {
		pix[i] = int(v) * 0x010101
	}
	return gozxing.NewRGBLuminanceSource(g.w, g.h, pix)
}

var qrHints = map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true}

func tryDecode(g *gray) []string {
	src := g.source()
	for _, s := range []gozxing.LuminanceSource{src, gozxing.NewInvertedLuminanceSource(src)} {
		for _, bin := range []gozxing.Binarizer{gozxing.NewHybridBinarizer(s), gozxing.NewGlobalHistgramBinarizer(s)} {
			bmp, err := gozxing.NewBinaryBitmap(bin)
			if err != nil {
				continue
			}
			if res, err := multiqr.NewQRCodeMultiReader().DecodeMultiple(bmp, qrHints); err == nil && len(res) > 0 {
				var out []string
				seen := map[string]bool{}
				for _, r := range res {
					if t := r.GetText(); !seen[t] {
						seen[t] = true
						out = append(out, t)
					}
				}
				return out
			}
			if res, err := qrcode.NewQRCodeReader().Decode(bmp, qrHints); err == nil {
				return []string{res.GetText()}
			}
		}
	}
	return nil
}

// decodeQRImage returns the text of every QR code found in the image. It tries
// several cleaned-up versions of the picture, since photos of a phone screen
// are often small, blurry, low-contrast or full of moiré.
func decodeQRImage(r io.Reader) ([]string, error) {
	img, _, err := image.Decode(r)
	if err != nil {
		return nil, errors.New("não consegui abrir a imagem (use PNG, JPG, BMP, GIF ou WEBP)")
	}
	base := toGray(img)
	side := base.w
	if base.h > side {
		side = base.h
	}

	// Working sizes: the original (capped), plus larger and smaller versions.
	var sizes []int
	add := func(s int) {
		if s < 200 || s > 2400 {
			return
		}
		for _, v := range sizes {
			if abs(v-s) < s/8 {
				return
			}
		}
		sizes = append(sizes, s)
	}
	add(min(side, 2400))
	add(side * 2)
	add(1600)
	add(1000)
	add(700)
	if side < 700 {
		add(side * 3)
	}

	for _, s := range sizes {
		g := base.scaleTo(s)
		st := g.blur3().stretch()
		for _, v := range []*gray{g, g.stretch(), st, st.sharpen(3), st.threshold(max(g.w, g.h)/40+4, 3)} {
			if out := tryDecode(v); out != nil {
				return out, nil
			}
		}
	}

	// The QR may be a small part of a larger photo: try overlapping crops,
	// each enlarged so the code gets more pixels per module.
	g := base.scaleTo(min(side, 2000))
	for _, frac := range []float64{0.6, 0.4} {
		cw, ch := int(float64(g.w)*frac), int(float64(g.h)*frac)
		steps := []float64{0, 0.5, 1}
		for _, fy := range steps {
			for _, fx := range steps {
				x0, y0 := int(float64(g.w-cw)*fx), int(float64(g.h-ch)*fy)
				c := g.crop(x0, y0, cw, ch).scaleTo(1400).blur3().stretch()
				for _, v := range []*gray{c, c.sharpen(3)} {
					if out := tryDecode(v); out != nil {
						return out, nil
					}
				}
			}
		}
	}
	return nil, errors.New("não encontrei um QR code legível na imagem. Dicas: exporte menos contas por vez (o QR fica maior e mais simples), aumente o brilho da tela do celular e fotografe de perto, sem reflexo")
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}
