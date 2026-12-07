// Example: keep a local users table in sync with SSO logins using GORM, and
// store sessions in the same database with sqlstore.
package main

import (
	"context"
	"errors"

	"gorm.io/gorm"
)

// User is the app's own users table.
type User struct {
	ID        uint   `gorm:"primaryKey"`
	SSOUserID string `gorm:"column:sso_user_id;uniqueIndex;size:64"`
	Name      string
	Email     string
	NIP       string `gorm:"column:nip;size:32"`
	OPD       string `gorm:"column:opd"`
	Role      string `gorm:"column:role;size:64"` // local role, managed by the app
}

// UserRepository implements usersync.Repository[User] with GORM.
type UserRepository struct{ DB *gorm.DB }

func (r UserRepository) FindBySSOID(ctx context.Context, ssoUserID string) (*User, error) {
	var u User
	err := r.DB.WithContext(ctx).Where("sso_user_id = ?", ssoUserID).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r UserRepository) Create(ctx context.Context, data map[string]any) (*User, error) {
	if err := r.DB.WithContext(ctx).Model(&User{}).Create(data).Error; err != nil {
		return nil, err
	}
	return r.FindBySSOID(ctx, data["sso_user_id"].(string))
}

func (r UserRepository) Update(ctx context.Context, u *User, data map[string]any) (*User, error) {
	if err := r.DB.WithContext(ctx).Model(u).Updates(data).Error; err != nil {
		return nil, err
	}
	return u, nil
}
