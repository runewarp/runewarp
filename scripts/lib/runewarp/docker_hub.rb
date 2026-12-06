# frozen_string_literal: true

require "json"
require "net/http"
require "set"
require "uri"

module Runewarp
  module DockerHub
    class Client
      HUB_BASE_URL = "https://hub.docker.com"
      REGISTRY_AUTH_URL = "https://auth.docker.io/token"
      REGISTRY_BASE_URL = "https://registry-1.docker.io"
      MANIFEST_ACCEPT = [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json"
      ].join(", ")

      def initialize(namespace:, repository:, requester: nil)
        @namespace = namespace
        @repository = repository
        @requester = requester || method(:perform_request)
        @registry_token = nil
      end

      def list_tags(page_size: 100)
        url = "#{HUB_BASE_URL}/v2/namespaces/#{@namespace}/repositories/#{@repository}/tags?page_size=#{page_size}"
        tags = []
        seen_urls = Set.new

        while url
          Core.die("Docker Hub tag pagination looped at #{url}") unless seen_urls.add?(url)

          uri = URI(url)
          unless uri.scheme == "https" && uri.host == "hub.docker.com"
            Core.die("unexpected Docker Hub pagination URL: #{url}")
          end

          request = Net::HTTP::Get.new(uri)
          request["Accept"] = "application/json"
          response = request!(uri, request, "Docker Hub tags for #{@namespace}/#{@repository}")
          payload = parse_json!(response.body, "Docker Hub tags for #{@namespace}/#{@repository}")

          results = payload["results"]
          Core.die("Docker Hub tags response missing results array") unless results.is_a?(Array)

          tags.concat(results)
          next_url = payload["next"]
          url = next_url.nil? || next_url.empty? ? nil : next_url
        end

        tags
      end

      def authenticate(username:, token:)
        uri = URI("#{HUB_BASE_URL}/v2/auth/token")
        request = Net::HTTP::Post.new(uri)
        request["Content-Type"] = "application/json"
        request["Accept"] = "application/json"
        request.body = JSON.generate("identifier" => username, "secret" => token)

        response = request!(uri, request, "Docker Hub login")
        payload = parse_json!(response.body, "Docker Hub login")
        access_token = payload["access_token"].to_s
        Core.die("Docker Hub login response did not include an access_token") if access_token.empty?

        access_token
      end

      def delete_tag(tag_name, auth_token:)
        uri = URI("#{HUB_BASE_URL}/v2/namespaces/#{@namespace}/repositories/#{@repository}/tags/#{URI.encode_www_form_component(tag_name)}/")
        request = Net::HTTP::Delete.new(uri)
        request["Authorization"] = "Bearer #{auth_token}"
        request["Accept"] = "application/json"

        request!(uri, request, "delete Docker Hub tag #{@namespace}/#{@repository}:#{tag_name}")
        true
      end

      def manifest_digests(digest)
        token = registry_pull_token
        uri = URI("#{REGISTRY_BASE_URL}/v2/#{@namespace}/#{@repository}/manifests/#{digest}")
        request = Net::HTTP::Get.new(uri)
        request["Authorization"] = "Bearer #{token}"
        request["Accept"] = MANIFEST_ACCEPT

        response = @requester.call(uri, request)
        return [] if response.code == "404"

        unless response.code.start_with?("2")
          Core.die("failed to fetch OCI manifest #{digest}: HTTP #{response.code} #{response.message}")
        end

        payload = parse_json!(response.body, "OCI manifest #{digest}")
        manifests = payload["manifests"]
        if manifests.is_a?(Array)
          return manifests.map do |entry|
            entry_digest = entry["digest"].to_s
            entry_digest unless entry_digest.empty?
          end.compact
        end

        return [digest] if payload["config"].is_a?(Hash) && payload["layers"].is_a?(Array)

        []
      rescue SocketError, SystemCallError, IOError => error
        Core.die("failed to reach OCI manifest #{digest}: #{error.message}")
      end

      private

      def registry_pull_token
        return @registry_token unless @registry_token.nil?

        uri = URI("#{REGISTRY_AUTH_URL}?service=registry.docker.io&scope=repository:#{@namespace}/#{@repository}:pull")
        request = Net::HTTP::Get.new(uri)
        request["Accept"] = "application/json"
        response = request!(uri, request, "Docker registry pull token")
        payload = parse_json!(response.body, "Docker registry pull token")
        @registry_token = (payload["token"] || payload["access_token"]).to_s
        Core.die("Docker registry auth response did not include a token") if @registry_token.empty?

        @registry_token
      end

      def request!(uri, request, label)
        response = @requester.call(uri, request)
        return response if response.code.start_with?("2")

        Core.die("failed to #{label}: HTTP #{response.code} #{response.message}")
      rescue SocketError, SystemCallError, IOError => error
        Core.die("failed to reach #{label}: #{error.message}")
      end

      def parse_json!(body, label)
        JSON.parse(body.to_s)
      rescue JSON::ParserError
        Core.die("#{label} returned invalid JSON")
      end

      def perform_request(uri, request)
        Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https") do |http|
          http.request(request)
        end
      end
    end

    module_function

    def tag_url_from_image_ref(image_ref)
      match = image_ref.match(%r{\Adocker\.io/(?<namespace>[^/]+)/(?<repository>[^/:]+):(?<tag>[^:]+)\z})
      raise Error, "error: docker-registry-tag-absent mode requires --image-ref in docker.io/<namespace>/<repository>:<tag> form" unless match

      "https://hub.docker.com/v2/namespaces/#{match[:namespace]}/repositories/#{match[:repository]}/tags/#{match[:tag]}"
    end

    def tag_status_from_image_ref(image_ref, http_getter: nil)
      override = ENV["RUNEWARP_DOCKER_HUB_STATUS_OVERRIDE"]
      return override unless override.nil? || override.empty?

      tag_lookup_url = tag_url_from_image_ref(image_ref)
      return http_getter.call(tag_lookup_url) if http_getter

      uri = URI(tag_lookup_url)
      request = Net::HTTP::Get.new(uri)

      response = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https") do |http|
        http.request(request)
      end

      response.code
    rescue SocketError, SystemCallError, IOError => error
      raise Error, "error: failed to query Docker Hub tag metadata for #{image_ref}: #{error.message}"
    end
  end
end
