package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
)

// User holds the schema definition for the User entity.
type User struct {
	ent.Schema
}

func (User) Fields() []ent.Field {
	return []ent.Field{
		field.String("email").
			MaxLen(100).
			Unique(),
		field.String("nick").
			MaxLen(100),
		field.String("password").
			Optional().
			Sensitive(),
		field.Enum("status").
			Values("active", "inactive", "manual_banned", "sys_banned").
			Default("active"),
		field.Int64("storage").
			Default(0),
		field.String("two_factor_secret").
			Sensitive().
			Optional(),
		field.String("avatar").
			Optional(),
		field.JSON("settings", &types.UserSetting{}).
			Default(&types.UserSetting{}).
			Optional(),
		// sso_sub 为外部 IdP（SSO）中的用户唯一标识，用于把 SSO 身份映射到本地账号。
		// 空值表示该账号未绑定 SSO；SQL 唯一索引允许多个 NULL，因此这里通过
		// 可选的唯一索引保证「一个 IdP 身份最多映射一个本地账号」，防止并发
		// 自动注册产生两个都绑定同一 sso_sub 的账号。
		field.String("sso_sub").
			MaxLen(255).
			Optional(),
		field.Int("group_users"),
	}
}

func (User) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("group", Group.Type).
			Ref("users").
			Field("group_users").
			Unique().
			Required(),
		edge.To("files", File.Type),
		edge.To("dav_accounts", DavAccount.Type),
		edge.To("shares", Share.Type),
		edge.To("passkey", Passkey.Type),
		edge.To("tasks", Task.Type),
		edge.To("fsevents", FsEvent.Type),
		edge.To("entities", Entity.Type),
		edge.To("oauth_grants", OAuthGrant.Type),
	}
}

func (User) Mixin() []ent.Mixin {
	return []ent.Mixin{
		CommonMixin{},
	}
}

// Indexes of the User.
func (User) Indexes() []ent.Index {
	return []ent.Index{
		// SECURITY: one IdP subject maps to at most one local account. Without
		// this, two concurrent SSO auto-registrations for the same identity
		// could each create an account bound to the same sub (the
		// GetBySsoSub -> Create sequence is not atomic), and the binding would
		// then be ambiguous.
		index.Fields("sso_sub").
			Unique(),
	}
}
