# frozen_string_literal: true

require "digest"

module Runewarp
  # Encodes an identity key's public key as the `rw1` identity text `runewarp identity show`
  # prints: the SHA-256 of its DER SubjectPublicKeyInfo as Bech32m (BIP 350) with human-readable
  # part `rw`. Encoding only; `tests/fixtures/identity/vectors.json` pins the result.
  module IdentityText
    module_function

    HRP = "rw"
    CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    BECH32M_CONSTANT = 0x2bc830a3
    GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].freeze

    def from_spki(spki_der)
      data = to_five_bit_groups(Digest::SHA256.digest(spki_der).bytes)
      "#{HRP}1#{(data + checksum(data)).map { |value| CHARSET[value] }.join}"
    end

    # Regroups 8-bit bytes into 5-bit values, padding the last group with zero bits.
    def to_five_bit_groups(bytes)
      bits = bytes.map { |byte| byte.to_s(2).rjust(8, "0") }.join
      bits.scan(/.{1,5}/).map { |group| group.ljust(5, "0").to_i(2) }
    end

    def checksum(data)
      expanded_hrp = HRP.bytes.map { |byte| byte >> 5 } + [0] + HRP.bytes.map { |byte| byte & 31 }
      residue = polymod(expanded_hrp + data + [0] * 6) ^ BECH32M_CONSTANT
      (0...6).map { |index| (residue >> (5 * (5 - index))) & 31 }
    end

    def polymod(values)
      values.reduce(1) do |checksum, value|
        top = checksum >> 25
        checksum = ((checksum & 0x1ffffff) << 5) ^ value
        GENERATOR.each_with_index { |generator, bit| checksum ^= generator if top[bit] == 1 }
        checksum
      end
    end
  end
end
