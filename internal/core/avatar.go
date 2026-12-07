package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	_ "image/png" // decoders for uploads
	"time"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp" // WebP decoder for uploads

	"github.com/sachin-acharya-projects/latchkey/internal/store"
)

// Profile picture limits.
const (
	AvatarSize      = 256     // output: 256×256 JPEG
	MaxAvatarUpload = 5 << 20 // 5 MiB
	maxAvatarPixels = 40_000_000
)

// NormalizeAvatar turns an uploaded PNG, JPEG or WebP into a 256×256 JPEG:
// centre-cropped to a square, resized, flattened onto white, re-encoded (so
// EXIF data such as GPS location is dropped).
func NormalizeAvatar(data []byte) ([]byte, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("not a PNG, JPEG or WebP image")
	}
	if cfg.Width*cfg.Height > maxAvatarPixels || cfg.Width < 16 || cfg.Height < 16 {
		return nil, fmt.Errorf("image is %d×%d; use one between 16×16 and about 6000×6000", cfg.Width, cfg.Height)
	}
	src, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("the image could not be read")
	}
	b := src.Bounds()
	side := min(b.Dx(), b.Dy())
	crop := image.Rect(b.Min.X+(b.Dx()-side)/2, b.Min.Y+(b.Dy()-side)/2, 0, 0)
	crop.Max = crop.Min.Add(image.Pt(side, side))
	dst := image.NewRGBA(image.Rect(0, 0, AvatarSize, AvatarSize))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src)
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, crop, draw.Over, nil)
	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: 85}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// SetAvatar stores a user's profile picture.
func (s *Service) SetAvatar(ctx context.Context, a Actor, userID string, upload []byte) error {
	img, err := NormalizeAvatar(upload)
	if err != nil {
		return &ValidationError{Fields: []FieldError{{"image", err.Error()}}}
	}
	return s.do(ctx, a, change{action: "user.avatar_set", targetType: "user", targetID: func() string { return userID }},
		func(q *store.Queries) error {
			if _, err := q.GetUser(ctx, s.realm, userID); err != nil {
				return err
			}
			return q.PutAvatar(ctx, userID, img)
		})
}

// RemoveAvatar deletes a user's profile picture.
func (s *Service) RemoveAvatar(ctx context.Context, a Actor, userID string) error {
	return s.do(ctx, a, change{action: "user.avatar_removed", targetType: "user", targetID: func() string { return userID }},
		func(q *store.Queries) error { return q.DeleteAvatar(ctx, userID) })
}

// Avatar returns a user's picture (JPEG) and when it changed.
func (s *Service) Avatar(ctx context.Context, userID string) ([]byte, time.Time, error) {
	return s.st.Q().GetAvatar(ctx, userID)
}

// AvatarURL is the API path of a user's picture ("" when there is none);
// the version parameter changes with every update, so it can be cached.
func AvatarURL(u User) string {
	if u.AvatarAt == nil {
		return ""
	}
	return fmt.Sprintf("/api/v1/users/%s/avatar?v=%d", u.ID, u.AvatarAt.Unix())
}
