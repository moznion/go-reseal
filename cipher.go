package colseal

import "context"

// Cipher is an Engine bound to one Scope. Create it with Engine.For.
//
// Its methods behave exactly like the Engine methods of the same name called
// with the bound Scope. A Cipher keeps referring to the Engine it came from;
// after a generation switch, build new Ciphers from the new Engine.
type Cipher struct {
	engine *Engine
	scope  Scope
}

// Encrypt is Engine.Encrypt with the bound Scope.
func (c *Cipher) Encrypt(ctx context.Context, plaintext []byte) ([]byte, error) {
	return c.engine.Encrypt(ctx, c.scope, plaintext)
}

// Decrypt is Engine.Decrypt with the bound Scope.
func (c *Cipher) Decrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	return c.engine.Decrypt(ctx, c.scope, ciphertext)
}

// NeedsRotation is Engine.NeedsRotation with the bound Scope.
func (c *Cipher) NeedsRotation(ctx context.Context, ciphertext []byte) (bool, error) {
	return c.engine.NeedsRotation(ctx, c.scope, ciphertext)
}

// Reencrypt is Engine.Reencrypt with the bound Scope.
func (c *Cipher) Reencrypt(ctx context.Context, ciphertext []byte) ([]byte, error) {
	return c.engine.Reencrypt(ctx, c.scope, ciphertext)
}
