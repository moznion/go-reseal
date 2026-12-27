# Generates testdata/v1_vectors.json with Ruby's OpenSSL binding, independently
# of the Go implementation. Test-only keys. Run once; committed vectors must
# never be regenerated from the Go code.
require "openssl"
require "json"
require "securerandom"

def aad(id, name, header)
  "reseal/v1".b + [id.bytesize].pack("n") + id.b + [name.bytesize].pack("n") + name.b + header
end

def seal(key, id, name, generation, plaintext)
  header = [1, 1, generation].pack("CCN")
  nonce = SecureRandom.random_bytes(12)
  c = OpenSSL::Cipher.new("aes-256-gcm").encrypt
  c.key = key
  c.iv = nonce
  a = aad(id, name, header)
  c.auth_data = a
  body = plaintext.empty? ? c.final : c.update(plaintext) + c.final
  {
    "id" => id, "key_name" => name, "generation" => generation,
    "key_hex" => key.unpack1("H*"), "plaintext_hex" => plaintext.unpack1("H*"),
    "aad_hex" => a.unpack1("H*"),
    "ciphertext_hex" => (header + nonce + body + c.auth_tag(16)).unpack1("H*"),
  }
end

seq = (0..31).to_a.pack("C*")
rev = (0..31).map { |i| 255 - i }.pack("C*")
zero = ([0] * 32).pack("C*")
out = [
  seal(zero, "account.email.v1", "pii", 1, "alice".b),
  seal(seq, "account.email.v1", "pii", 256, "alice".b),
  seal(seq, "account.email.v1", "pii", 0x01020304, "".b),
  seal(rev, "account.email.v1", "pii", 0xFFFFFFFF, [0, 255, 128, 127, 10, 0].pack("C*")),
  seal(rev, "顧客.住所.v1", "pii-日本", 2, "東京都".b),
]
puts JSON.pretty_generate(out)
