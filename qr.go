package main

import (
	"errors"
	"image"
	"image/color"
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

// decodeQRImage returns the text of every QR code found in the image.
func decodeQRImage(r io.Reader) ([]string, error) {
	img, _, err := image.Decode(r)
	if err != nil {
		return nil, errors.New("não consegui abrir a imagem (use PNG, JPG, BMP, GIF ou WEBP)")
	}
	tries := []image.Image{img}
	b := img.Bounds()
	if b.Dx() > 1200 || b.Dy() > 1200 {
		tries = append(tries, downscale(img, 2))
	}
	if b.Dx() > 2400 || b.Dy() > 2400 {
		tries = append(tries, downscale(img, 4))
	}
	hints := map[gozxing.DecodeHintType]interface{}{gozxing.DecodeHintType_TRY_HARDER: true}
	for _, im := range tries {
		bmp, err := gozxing.NewBinaryBitmapFromImage(im)
		if err != nil {
			continue
		}
		if res, err := multiqr.NewQRCodeMultiReader().DecodeMultiple(bmp, hints); err == nil && len(res) > 0 {
			var out []string
			seen := map[string]bool{}
			for _, r := range res {
				if t := r.GetText(); !seen[t] {
					seen[t] = true
					out = append(out, t)
				}
			}
			return out, nil
		}
		if res, err := qrcode.NewQRCodeReader().Decode(bmp, hints); err == nil {
			return []string{res.GetText()}, nil
		}
	}
	return nil, errors.New("nenhum QR code encontrado na imagem. Tente um print mais nítido, só com o QR")
}

func downscale(img image.Image, f int) image.Image {
	b := img.Bounds()
	w, h := b.Dx()/f, b.Dy()/f
	out := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var sum uint32
			for dy := 0; dy < f; dy++ {
				for dx := 0; dx < f; dx++ {
					g := color.GrayModel.Convert(img.At(b.Min.X+x*f+dx, b.Min.Y+y*f+dy)).(color.Gray)
					sum += uint32(g.Y)
				}
			}
			out.SetGray(x, y, color.Gray{Y: uint8(sum / uint32(f*f))})
		}
	}
	return out
}
