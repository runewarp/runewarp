# frozen_string_literal: true

require "json"
require "openssl"

require_relative "support/test_helper"
require_relative "../lib/runewarp"

class IdentityTextTest < Minitest::Test
  VECTORS = JSON.parse(File.read(File.join(REPO_ROOT, "tests/fixtures/identity/vectors.json")))

  def test_the_vector_spki_encodes_to_the_vector_identity
    spki = [VECTORS.fetch("spki_der_hex")].pack("H*")

    assert_equal(VECTORS.fetch("identity"), Runewarp::IdentityText.from_spki(spki))
  end

  def test_the_vector_key_encodes_to_the_vector_identity
    key = OpenSSL::PKey.read(VECTORS.fetch("private_key_pem"))

    assert_equal(VECTORS.fetch("identity"), Runewarp::IdentityText.from_spki(key.public_to_der))
  end
end
