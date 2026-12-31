# Generates testdata/v1_vectors.json with Ruby's OpenSSL binding,
# independently of the Go implementation: XAES-256-GCM is built here from
# AES-256-ECB and AES-256-GCM as https://c2sp.org/XAES-256-GCM describes it,
# and checked against the test vectors of that document before anything is
# written. Test-only keys and fixed nonces, so that a run gives the same
# bytes every time.
#
# Write to a temporary file and compare it with the committed one, so that a
# run that fails leaves the committed vectors alone:
#
#   ruby testdata/gen_vectors.rb > "${TMPDIR:-/tmp}/v1_vectors.json" &&
#     cmp "${TMPDIR:-/tmp}/v1_vectors.json" testdata/v1_vectors.json
#
# Tested with Ruby 4.0.10, its openssl gem 4.0.2 and OpenSSL 3.5.5. The
# script needs Ruby 3.0 or later; the Ruby 2.6 of macOS cannot parse it.
#
# From the first release on, the committed vectors are never generated
# again.
require "openssl"
require "json"

def aes_block(key, block)
  c = OpenSSL::Cipher.new("aes-256-ecb").encrypt
  c.key = key
  c.padding = 0
  c.update(block) + c.final
end

def xor(a, b)
  a.bytes.zip(b.bytes).map { |x, y| x ^ y }.pack("C*")
end

# AES-CMAC (NIST SP 800-38B) of a message of one whole block.
def cmac_block(key, message)
  raise "not one block" unless message.bytesize == 16
  l = aes_block(key, "\0" * 16).unpack1("H*").to_i(16)
  k1 = l << 1
  k1 = (k1 ^ 0x87) & ((1 << 128) - 1) if l[127] == 1
  aes_block(key, xor(message, [format("%032x", k1)].pack("H*")))
end

def xaes_seal(key, nonce, plaintext, aad)
  raise "nonce" unless nonce.bytesize == 24
  derived = [1, 2].map { |i| cmac_block(key, [i, "X", 0].pack("nA1C") + nonce[0, 12]) }.join
  c = OpenSSL::Cipher.new("aes-256-gcm").encrypt
  c.key = derived
  c.iv = nonce[12, 12]
  c.auth_data = aad
  body = plaintext.empty? ? c.final : c.update(plaintext) + c.final
  body + c.auth_tag(16)
end

def hex(s) = s.unpack1("H*")

[
  ["\x01".b, "".b, "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"],
  ["\x03".b, "c2sp.org/XAES-256-GCM".b, "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"],
].each do |byte, aad, want|
  got = hex(xaes_seal(byte * 32, "ABCDEFGHIJKLMNOPQRSTUVWX".b, "XAES-256-GCM".b, aad))
  abort "the C2SP test vector does not match: #{got}" unless got == want
end

def aad(id, name, header)
  "reseal/v1".b + [id.bytesize].pack("n") + id.b + [name.bytesize].pack("n") + name.b + header
end

def seal(key, first, id, name, generation, plaintext)
  header = [1, generation].pack("CN")
  nonce = (0..23).map { |i| (first + 3 * i) & 0xFF }.pack("C*")
  a = aad(id, name, header)
  {
    "id" => id, "key_name" => name, "generation" => generation,
    "key_hex" => hex(key), "nonce_hex" => hex(nonce), "plaintext_hex" => hex(plaintext),
    "aad_hex" => hex(a),
    "ciphertext_hex" => hex(header + nonce + xaes_seal(key, nonce, plaintext, a)),
  }
end

# The Scope.ID of a value that is bound to a record, as FORMAT.md defines it.
def bound_id(purpose, record)
  "reseal/bound/v1:" + [purpose, *record].map { |field| "#{field.bytesize}:#{field}," }.join
end

def seal_bound(key, first, purpose, record, name, generation, plaintext)
  { "purpose" => purpose, "record" => record }
    .merge(seal(key, first, bound_id(purpose, record), name, generation, plaintext))
end

def key_from(first) = (0..31).map { |i| first + i }.pack("C*")

rev = (0..31).map { |i| 255 - i }.pack("C*")
zero = "\0".b * 32
out = [
  seal(zero, 0x10, "account.email.v1", "pii", 1, "alice".b),
  seal(key_from(0x00), 0x21, "account.email.v1", "pii", 256, "alice".b),
  seal(key_from(0x20), 0x31, "account.email.v1", "pii", 0x01020304, "".b),
  seal(rev, 0x41, "account.email.v1", "pii", 0xFFFFFFFF, [0, 255, 128, 127, 10, 0].pack("C*")),
  seal(rev, 0x52, "顧客.住所.v1", "pii-日本", 2, "東京都".b),
  seal(key_from(0x40), 0x63, "account.email.v1", "pii", 3, "\xA5".b * 33),
  seal(key_from(0x80), 0x74, "account.note.v1", "pii", 65536, (0..255).to_a.pack("C*") * 4),
  seal_bound(zero, 0x10, "account.email.v1", ["tenant-7", "user-42"], "pii", 1, "alice".b),
  seal_bound(key_from(0x00), 0x21, "account.email.v1", ["tenant-7", "", "ユーザー"], "pii", 256, "alice".b),
  seal_bound(key_from(0x20), 0x31, "顧客.住所.v1", ["東京"], "pii-日本", 2, "東京都".b),
  seal_bound(rev, 0x41, "account.email.v1", ["a,1:b", "\0", "007"], "pii", 3, "".b),
  seal_bound(key_from(0x40), 0x52, "p", ["a" * 9, "b" * 10, "c" * 99, "d" * 100], "pii", 4, "alice".b),
]
puts JSON.pretty_generate(out)
