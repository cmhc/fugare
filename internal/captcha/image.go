package captcha

import (
	"bytes"
	crand "crypto/rand"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"math"
	"math/rand"
	"strings"
)

const (
	imageWidth  = 180
	imageHeight = 64
	glyphWidth  = 5
	glyphHeight = 7
	glyphScale  = 5
)

// glyphs is a compact 5x7 bitmap font containing only the characters in
// codeAlphabet.
var glyphs = map[rune][glyphHeight]string{
	'A': {".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"},
	'B': {"####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."},
	'C': {".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."},
	'D': {"####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."},
	'E': {"#####", "#....", "#....", "####.", "#....", "#....", "#####"},
	'F': {"#####", "#....", "#....", "####.", "#....", "#....", "#...."},
	'G': {".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".###."},
	'H': {"#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"},
	'J': {"..###", "....#", "....#", "....#", "....#", "#...#", ".###."},
	'K': {"#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"},
	'M': {"#...#", "##.##", "#.#.#", "#.#.#", "#...#", "#...#", "#...#"},
	'N': {"#...#", "##..#", "#.#.#", "#.#.#", "#..##", "#...#", "#...#"},
	'P': {"####.", "#...#", "#...#", "####.", "#....", "#....", "#...."},
	'Q': {".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"},
	'R': {"####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"},
	'S': {".###.", "#...#", "#....", ".###.", "....#", "#...#", ".###."},
	'T': {"#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."},
	'U': {"#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."},
	'V': {"#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#.."},
	'W': {"#...#", "#...#", "#...#", "#.#.#", "#.#.#", "##.##", "#...#"},
	'X': {"#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"},
	'Y': {"#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."},
	'Z': {"#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"},
	'2': {".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"},
	'3': {".###.", "#...#", "....#", "..##.", "....#", "#...#", ".###."},
	'4': {"...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#."},
	'5': {"#####", "#....", "#....", "####.", "....#", "#...#", ".###."},
	'6': {"..##.", ".#...", "#....", "####.", "#...#", "#...#", ".###."},
	'7': {"#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."},
	'8': {".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."},
	'9': {".###.", "#...#", "#...#", ".####", "....#", "...#.", ".##.."},
}

var (
	backgrounds = []color.RGBA{
		{R: 248, G: 250, B: 252, A: 255},
		{R: 239, G: 246, B: 255, A: 255},
		{R: 245, G: 243, B: 255, A: 255},
		{R: 240, G: 253, B: 244, A: 255},
	}
	glyphColors = []color.RGBA{
		{R: 30, G: 41, B: 59, A: 255},
		{R: 49, G: 46, B: 129, A: 255},
		{R: 30, G: 58, B: 138, A: 255},
		{R: 127, G: 29, B: 29, A: 255},
		{R: 6, G: 78, B: 59, A: 255},
		{R: 76, G: 29, B: 149, A: 255},
	}
	lineColors = []color.RGBA{
		{R: 148, G: 163, B: 184, A: 255},
		{R: 125, G: 211, B: 252, A: 255},
		{R: 253, G: 186, B: 116, A: 255},
		{R: 167, G: 139, B: 250, A: 255},
		{R: 134, G: 239, B: 172, A: 255},
	}
	noiseColors = []color.RGBA{
		{R: 203, G: 213, B: 225, A: 255},
		{R: 196, G: 181, B: 253, A: 255},
		{R: 147, G: 197, B: 253, A: 255},
		{R: 253, G: 164, B: 175, A: 255},
		{R: 110, G: 231, B: 183, A: 255},
	}
)

func renderPNG(code string) ([]byte, error) {
	if code == "" {
		return nil, errors.New("captcha: empty code")
	}
	img := image.NewRGBA(image.Rect(0, 0, imageWidth, imageHeight))
	rng := newImageRand()

	bg := backgrounds[rng.Intn(len(backgrounds))]
	draw.Draw(img, img.Bounds(), &image.Uniform{C: bg}, image.Point{}, draw.Src)

	for i := 0; i < 110; i++ {
		x := rng.Intn(imageWidth)
		y := rng.Intn(imageHeight)
		img.SetRGBA(x, y, noiseColors[rng.Intn(len(noiseColors))])
	}
	for i := 0; i < 3; i++ {
		drawCurve(img, rng, lineColors[rng.Intn(len(lineColors))])
	}

	// Draw each character with a small jitter and slant so simple template
	// matching does not line up perfectly while remaining readable.
	advance := 30
	startX := 12
	for i, r := range strings.ToUpper(code) {
		pattern, ok := glyphs[r]
		if !ok {
			continue
		}
		c := glyphColors[rng.Intn(len(glyphColors))]
		x0 := startX + i*advance + rng.Intn(5) - 2
		y0 := 12 + rng.Intn(9)
		slant := rng.Intn(3) - 1
		if i >= 5 {
			// Keep longer custom test codes inside the canvas.
			x0 = 4 + i*(imageWidth-8)/len([]rune(code))
		}
		for row := 0; row < glyphHeight; row++ {
			shift := 0
			if slant != 0 {
				shift = ((row - 3) * slant) / 3
			}
			for col := 0; col < glyphWidth; col++ {
				if pattern[row][col] != '#' {
					continue
				}
				for sy := 0; sy < glyphScale; sy++ {
					for sx := 0; sx < glyphScale; sx++ {
						x := x0 + col*glyphScale + sx + shift
						y := y0 + row*glyphScale + sy
						if image.Pt(x, y).In(img.Bounds()) {
							img.SetRGBA(x, y, c)
						}
					}
				}
			}
		}
	}

	for i := 0; i < 2; i++ {
		drawCurve(img, rng, lineColors[rng.Intn(len(lineColors))])
	}
	for i := 0; i < 45; i++ {
		x := rng.Intn(imageWidth)
		y := rng.Intn(imageHeight)
		img.SetRGBA(x, y, noiseColors[rng.Intn(len(noiseColors))])
	}

	var buf bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := encoder.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func newImageRand() *rand.Rand {
	var seedBytes [8]byte
	if _, err := crand.Read(seedBytes[:]); err == nil {
		return rand.New(rand.NewSource(int64(binary.LittleEndian.Uint64(seedBytes[:]))))
	}
	return rand.New(rand.NewSource(1))
}

func drawCurve(img *image.RGBA, rng *rand.Rand, c color.RGBA) {
	phase := rng.Float64() * 6.28
	amp := 4.0 + rng.Float64()*10.0
	freq := 0.03 + rng.Float64()*0.05
	midY := float64(12 + rng.Intn(imageHeight-24))
	for x := 0; x < imageWidth; x++ {
		y := midY + amp*math.Sin(phase+float64(x)*freq)
		yi := int(y)
		for dy := 0; dy <= 1; dy++ {
			if image.Pt(x, yi+dy).In(img.Bounds()) {
				img.SetRGBA(x, yi+dy, c)
			}
		}
	}
}
