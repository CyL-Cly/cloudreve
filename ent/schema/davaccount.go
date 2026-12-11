package schema

import (
	"entgo.io/ent"
	"entgo.io/ent/schema/edge"
	"entgo.io/ent/schema/field"
	"entgo.io/ent/schema/index"
	"github.com/cloudreve/Cloudreve/v4/inventory/types"
	"github.com/cloudreve/Cloudreve/v4/pkg/boolset"
)

// DavAccount holds the schema definition for the DavAccount entity.
type DavAccount struct {
	ent.Schema
}

// Fields of the DavAccount.
func (DavAccount) Fields() []ent.Field {
	return []ent.Field{
		field.String("name"),
		field.Text("uri"),
		field.String("password").
			Sensitive(),
		field.Bytes("options").GoType(&boolset.BooleanSet{}),
		field.JSON("props", &types.DavAccountProps{}).
			Optional(),
		field.Int("owner_id"),
	}
}

// Edges of the DavAccount.
func (DavAccount) Edges() []ent.Edge {
	return []ent.Edge{
		edge.From("owner", User.Type).
			Ref("dav_accounts").
			Field("owner_id").
			Unique().
			Required(),
	}
}

// Indexes of the DavAccount.
func (DavAccount) Indexes() []ent.Index {
	return []ent.Index{
		// Accounts are looked up per owner. The previous unique index on
		// (owner_id, password) only existed to stop two accounts from sharing the
		// same plaintext credential; passwords are now stored as salted argon2id
		// hashes, so that constraint is meaningless (every hash differs) and the
		// column can no longer serve as a lookup path.
		index.Fields("owner_id"),
	}
}

func (DavAccount) Mixin() []ent.Mixin {
	return []ent.Mixin{
		CommonMixin{},
	}
}
