package proxmox

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/hashicorp/vault/sdk/framework"
	"github.com/hashicorp/vault/sdk/logical"
)

func pathCredentials(b *proxmoxBackend) *framework.Path {
	return &framework.Path{
		Pattern: "creds/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeLowerCaseString,
				Description: "Name of the role",
				Required:    true,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.ReadOperation: &framework.PathOperation{
				Callback: b.pathCredentialsRead,
			},
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathCredentialsRead,
			},
		},
		HelpSynopsis:    pathCredentialsHelpSyn,
		HelpDescription: pathCredentialsHelpDesc,
	}
}

func (b *proxmoxBackend) createToken(ctx context.Context, s logical.Storage, role *proxmoxRoleEntry, ttl time.Duration) (*proxmoxToken, error) {
	client, err := b.getClient(ctx, s)
	if err != nil {
		return nil, err
	}

	expire := time.Now().Add(ttl).Unix()

	token, err := createToken(client, role.User, role.Realm, expire, role.PrivilegeSeparation)
	if err != nil {
		return nil, fmt.Errorf("error creating Proxmox API token for role '%v': %w", role.Name, err)
	}

	if token == nil {
		return nil, errors.New("error creating Proxmox API token")
	}

	// With privilege separation the freshly created token has no privileges until
	// it is granted an ACL. Grant the configured roles at the configured path and
	// roll back the token if the grant fails, so we never hand out a useless token.
	if role.PrivilegeSeparation {
		tokenIDFull := fmt.Sprintf("%s@%s!%s", role.User, role.Realm, token.TokenID)
		if err := grantTokenACL(client, tokenIDFull, role.ACLPath, role.ACLRoles, role.ACLPropagate); err != nil {
			if delErr := deleteToken(client, role.User, role.Realm, token.TokenID); delErr != nil {
				return nil, fmt.Errorf("error granting ACL to token for role '%v': %w (additionally, rollback failed to delete the token: %v)", role.Name, err, delErr)
			}
			return nil, fmt.Errorf("error granting ACL to token for role '%v': %w", role.Name, err)
		}
	}

	return token, nil
}

func (b *proxmoxBackend) createUserCreds(ctx context.Context, req *logical.Request, role *proxmoxRoleEntry) (*logical.Response, error) {
	// Resolve the lease TTL the way Vault does (role, else mount default, capped
	// by the max TTL), so that the Proxmox token always carries an expiry.
	ttl, warnings, err := framework.CalculateTTL(b.System(), 0, role.TTL, 0, role.MaxTTL, 0, time.Time{})
	if err != nil {
		return nil, fmt.Errorf("error calculating TTL for role '%v': %w", role.Name, err)
	}

	token, err := b.createToken(ctx, req.Storage, role, ttl)
	if err != nil {
		return nil, err
	}

	tokenIDFull := fmt.Sprintf("%s@%s!%s", role.User, role.Realm, token.TokenID)

	resp := b.Secret(proxmoxTokenType).Response(map[string]interface{}{
		"token_id":      token.TokenID,
		"token_id_full": tokenIDFull,
		"secret":        token.Secret,
	}, map[string]interface{}{
		"token_id": token.TokenID,
		"role":     role.Name,
		// Record who owns the token, so that revoke and renew still act on it
		// after the role is edited or deleted.
		"user":                 role.User,
		"realm":                role.Realm,
		"privilege_separation": role.PrivilegeSeparation,
	})

	resp.Secret.TTL = ttl
	for _, w := range warnings {
		resp.AddWarning(w)
	}

	if role.MaxTTL > 0 {
		resp.Secret.MaxTTL = role.MaxTTL
	}

	return resp, nil
}

func (b *proxmoxBackend) pathCredentialsRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	roleName := d.Get("name").(string)

	roleEntry, err := b.getRole(ctx, req.Storage, roleName)
	if err != nil {
		return nil, fmt.Errorf("error retrieving role: %w", err)
	}

	if roleEntry == nil {
		return nil, errors.New("error retrieving role: role is nil")
	}

	return b.createUserCreds(ctx, req, roleEntry)
}

const pathCredentialsHelpSyn = `
Generate a Proxmox API token from a specific Vault role.
`

const pathCredentialsHelpDesc = `
This path generates a Proxmox API token based on a particular role.
`
