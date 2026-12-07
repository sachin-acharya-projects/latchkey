package core

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func TestAvatar(t *testing.T) {
	e := setup(t)
	u := must[User](t)(e.svc.CreateUser(ctx, e.a, NewUser{Username: "alice"}))
	// A wide PNG with transparency: cropped to a square, flattened, 256×256 JPEG.
	src := image.NewNRGBA(image.Rect(0, 0, 800, 400))
	for x := 300; x < 500; x++ {
		for y := 0; y < 400; y++ {
			src.Set(x, y, color.NRGBA{200, 30, 30, 255})
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, src)
	if err := e.svc.SetAvatar(ctx, e.a, u.ID, buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	img, _, err := e.svc.Avatar(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := jpeg.Decode(bytes.NewReader(img))
	if err != nil || dec.Bounds().Dx() != 256 || dec.Bounds().Dy() != 256 {
		t.Fatalf("stored avatar: %v %v", err, dec.Bounds())
	}
	if r, _, _, _ := dec.At(128, 128).RGBA(); r>>8 < 150 {
		t.Fatal("the centre of the image should be kept")
	}
	if r, g, b, _ := dec.At(5, 5).RGBA(); r>>8 < 240 || g>>8 < 240 || b>>8 < 240 {
		t.Fatal("transparent areas should become white")
	}
	got := must[User](t)(e.svc.GetUser(ctx, u.ID))
	if got.AvatarAt == nil {
		t.Fatal("avatar_at not set")
	}
	wantFieldErr(t, e.svc.SetAvatar(ctx, e.a, u.ID, []byte("not an image")), "image")
	if err := e.svc.RemoveAvatar(ctx, e.a, u.ID); err != nil {
		t.Fatal(err)
	}
	if got := must[User](t)(e.svc.GetUser(ctx, u.ID)); got.AvatarAt != nil {
		t.Fatal("avatar_at should be cleared")
	}
}
