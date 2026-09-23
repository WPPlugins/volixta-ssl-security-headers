<?php
/**
 * Minimal ACME v2 client built for Volixta SSL & Security Headers.
 *
 * Implements the RFC 8555 flow needed for Let's Encrypt HTTP-01 and manual DNS-01 issuance.
 * It deliberately does not depend on another WordPress SSL plugin.
 */

if (! defined('ABSPATH')) exit;

final class Volissam_ACME_Client
{
    private $directory_url;
    private $account_key_pem;
    private $account_key;
    private $jwk = [];
    private $kid = '';
    private $nonce = '';
    private $directory = [];
    private $timeout = 25;

    public function __construct(string $directory_url, string $account_key_pem, string $kid = '')
    {
        if (! function_exists('openssl_pkey_get_private')) {
            throw new RuntimeException('OpenSSL is required for ACME certificate management.');
        }

        $this->directory_url = esc_url_raw($directory_url);
        $this->account_key_pem = $account_key_pem;
        $this->kid = trim($kid);
        $this->account_key = openssl_pkey_get_private($account_key_pem);

        if (! $this->account_key) {
            throw new RuntimeException('Unable to load the ACME account private key.');
        }

        $details = openssl_pkey_get_details($this->account_key);
        if (! is_array($details) || empty($details['rsa']['n']) || empty($details['rsa']['e'])) {
            throw new RuntimeException('The ACME account key must be an RSA key.');
        }

        $this->jwk = [
            'e'   => self::b64url($details['rsa']['e']),
            'kty' => 'RSA',
            'n'   => self::b64url($details['rsa']['n']),
        ];
    }

    public function get_kid(): string
    {
        return $this->kid;
    }

    public function get_directory(): array
    {
        if (! empty($this->directory)) {
            return $this->directory;
        }

        $response = wp_remote_get($this->directory_url, [
            'timeout'             => $this->timeout,
            'redirection'         => 2,
            'sslverify'           => true,
            'reject_unsafe_urls'  => true,
            'limit_response_size' => 262144,
            'headers'             => ['Accept' => 'application/json'],
        ]);

        if (is_wp_error($response)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException('Unable to reach the ACME directory: ' . sanitize_text_field($response->get_error_message()));
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        $body = json_decode(wp_remote_retrieve_body($response), true);
        if ($code !== 200 || ! is_array($body)) {
            throw new RuntimeException('The ACME directory returned an invalid response.');
        }

        foreach (['newNonce', 'newAccount', 'newOrder'] as $required) {
            if (empty($body[$required]) || ! is_string($body[$required])) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                throw new RuntimeException('The ACME directory is missing the ' . sanitize_text_field($required) . ' endpoint.');
            }
        }

        $this->directory = $body;
        return $body;
    }

    public function get_terms_url(): string
    {
        $directory = $this->get_directory();
        $tos = $directory['meta']['termsOfService'] ?? '';
        return is_string($tos) ? esc_url_raw($tos) : '';
    }

    public function ensure_account(string $email, bool $terms_agreed): string
    {
        if (! is_email($email)) {
            throw new InvalidArgumentException('A valid email address is required for the ACME account.');
        }
        if (! $terms_agreed) {
            throw new InvalidArgumentException('The certificate authority terms must be accepted before creating an ACME account.');
        }

        $directory = $this->get_directory();
        $response = $this->signed_request(
            $directory['newAccount'],
            [
                'termsOfServiceAgreed' => true,
                'contact' => ['mailto:' . sanitize_email($email)],
            ],
            false
        );

        $code = (int) wp_remote_retrieve_response_code($response);
        if (! in_array($code, [200, 201], true)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(sanitize_text_field($this->response_error($response, 'Unable to create or retrieve the ACME account.')));
        }

        $kid = (string) wp_remote_retrieve_header($response, 'location');
        if ($kid === '') {
            throw new RuntimeException('The ACME server did not return an account location.');
        }

        $this->kid = esc_url_raw($kid);

        // Keep the contact address synchronized when an existing account key is reused.
        $contact_response = $this->signed_request($this->kid, ['contact' => ['mailto:' . sanitize_email($email)]], true);
        $contact_code = (int) wp_remote_retrieve_response_code($contact_response);
        if ($contact_code !== 200) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(sanitize_text_field($this->response_error($contact_response, 'Unable to synchronize the ACME account contact address.')));
        }

        return $this->kid;
    }

    public function create_order(array $domains): array
    {
        if ($this->kid === '') {
            throw new RuntimeException('ACME account is not initialized.');
        }

        $identifiers = [];
        foreach ($domains as $domain) {
            $domain = strtolower(trim((string) $domain));
            if ($domain === '') {
                throw new InvalidArgumentException('Empty domains are not supported.');
            }
            $base = strpos($domain, '*.') === 0 ? substr($domain, 2) : $domain;
            if ($base === '' || strpos($base, '*') !== false) {
                throw new InvalidArgumentException('The wildcard domain is invalid.');
            }
            $identifiers[] = ['type' => 'dns', 'value' => $domain];
        }

        if (empty($identifiers)) {
            throw new InvalidArgumentException('At least one domain is required.');
        }

        $directory = $this->get_directory();
        $response = $this->signed_request($directory['newOrder'], ['identifiers' => $identifiers], true);
        $code = (int) wp_remote_retrieve_response_code($response);

        if (! in_array($code, [201, 200], true)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(sanitize_text_field($this->response_error($response, 'Unable to create the ACME order.')));
        }

        $body = json_decode(wp_remote_retrieve_body($response), true);
        if (! is_array($body) || empty($body['authorizations']) || empty($body['finalize'])) {
            throw new RuntimeException('The ACME order response is incomplete.');
        }

        $order_url = (string) wp_remote_retrieve_header($response, 'location');
        if ($order_url === '') {
            throw new RuntimeException('The ACME server did not return an order URL.');
        }

        $body['_order_url'] = esc_url_raw($order_url);
        return $body;
    }

    public function get_authorization(string $authorization_url): array
    {
        $response = $this->signed_request($authorization_url, null, true);
        $code = (int) wp_remote_retrieve_response_code($response);
        $body = json_decode(wp_remote_retrieve_body($response), true);

        if ($code !== 200 || ! is_array($body)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(sanitize_text_field($this->response_error($response, 'Unable to retrieve ACME authorization.')));
        }
        return $body;
    }

    public function find_http_challenge(array $authorization): array
    {
        if (empty($authorization['challenges']) || ! is_array($authorization['challenges'])) {
            throw new RuntimeException('The ACME authorization contains no challenges.');
        }

        foreach ($authorization['challenges'] as $challenge) {
            if (is_array($challenge) && ($challenge['type'] ?? '') === 'http-01' && ! empty($challenge['url']) && ! empty($challenge['token'])) {
                return $challenge;
            }
        }

        throw new RuntimeException('The certificate authority did not offer an HTTP-01 challenge for this domain.');
    }

    public function find_dns_challenge(array $authorization): array
    {
        if (empty($authorization['challenges']) || ! is_array($authorization['challenges'])) {
            throw new RuntimeException('The ACME authorization contains no challenges.');
        }

        foreach ($authorization['challenges'] as $challenge) {
            if (is_array($challenge) && ($challenge['type'] ?? '') === 'dns-01' && ! empty($challenge['url']) && ! empty($challenge['token'])) {
                return $challenge;
            }
        }

        throw new RuntimeException('The certificate authority did not offer a DNS-01 challenge for this domain.');
    }

    public function dns_txt_value(string $token): string
    {
        return self::b64url(hash('sha256', $this->key_authorization($token), true));
    }

    public function key_authorization(string $token): string
    {
        $thumbprint_json = wp_json_encode($this->jwk, JSON_UNESCAPED_SLASHES);
        $thumbprint = hash('sha256', $thumbprint_json, true);
        return $token . '.' . self::b64url($thumbprint);
    }

    public function trigger_challenge(string $challenge_url): array
    {
        $response = $this->signed_request($challenge_url, (object) [], true);
        $code = (int) wp_remote_retrieve_response_code($response);
        $body = json_decode(wp_remote_retrieve_body($response), true);

        if (! in_array($code, [200, 202], true) || ! is_array($body)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(sanitize_text_field($this->response_error($response, 'The ACME challenge could not be started.')));
        }
        return $body;
    }

    public function wait_for_authorization(string $authorization_url, int $max_attempts = 15): array
    {
        for ($attempt = 0; $attempt < $max_attempts; $attempt++) {
            if ($attempt > 0) {
                sleep(2);
            }

            $authorization = $this->get_authorization($authorization_url);
            $status = (string) ($authorization['status'] ?? '');

            if ($status === 'valid') {
                return $authorization;
            }
            if (in_array($status, ['invalid', 'expired', 'deactivated', 'revoked'], true)) {
                $detail = '';
                if (! empty($authorization['challenges']) && is_array($authorization['challenges'])) {
                    foreach ($authorization['challenges'] as $challenge) {
                        if (in_array(($challenge['type'] ?? ''), ['http-01', 'dns-01'], true) && ! empty($challenge['error']['detail'])) {
                            $detail = sanitize_text_field((string) $challenge['error']['detail']);
                            break;
                        }
                    }
                }
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                throw new RuntimeException('ACME authorization failed.' . ($detail !== '' ? ' ' . sanitize_text_field($detail) : ''));
            }
        }

        throw new RuntimeException('Timed out while waiting for ACME domain validation.');
    }

    public function finalize_order(string $finalize_url, string $csr_der): array
    {
        $response = $this->signed_request($finalize_url, ['csr' => self::b64url($csr_der)], true);
        $code = (int) wp_remote_retrieve_response_code($response);
        $body = json_decode(wp_remote_retrieve_body($response), true);

        if (! in_array($code, [200, 202], true) || ! is_array($body)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(sanitize_text_field($this->response_error($response, 'Unable to finalize the ACME order.')));
        }
        return $body;
    }

    public function wait_for_order(string $order_url, int $max_attempts = 15): array
    {
        for ($attempt = 0; $attempt < $max_attempts; $attempt++) {
            if ($attempt > 0) {
                sleep(2);
            }

            $response = $this->signed_request($order_url, null, true);
            $code = (int) wp_remote_retrieve_response_code($response);
            $body = json_decode(wp_remote_retrieve_body($response), true);

            if ($code !== 200 || ! is_array($body)) {
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                throw new RuntimeException(sanitize_text_field($this->response_error($response, 'Unable to refresh the ACME order.')));
            }

            $status = (string) ($body['status'] ?? '');
            if ($status === 'valid' && ! empty($body['certificate'])) {
                return $body;
            }
            if ($status === 'invalid') {
                $detail = ! empty($body['error']['detail']) ? sanitize_text_field((string) $body['error']['detail']) : '';
                // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
                throw new RuntimeException('ACME order became invalid.' . ($detail !== '' ? ' ' . sanitize_text_field($detail) : ''));
            }
        }

        throw new RuntimeException('Timed out while waiting for the certificate order to complete.');
    }

    public function download_certificate(string $certificate_url): string
    {
        $response = $this->signed_request($certificate_url, null, true, 'application/pem-certificate-chain');
        $code = (int) wp_remote_retrieve_response_code($response);
        $body = trim((string) wp_remote_retrieve_body($response));

        if ($code !== 200 || strpos($body, '-----BEGIN CERTIFICATE-----') === false) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException(sanitize_text_field($this->response_error($response, 'Unable to download the issued certificate.')));
        }
        return $body . "\n";
    }

    private function signed_request(string $url, $payload, bool $use_kid, string $accept = 'application/json', bool $allow_bad_nonce_retry = true)
    {
        $nonce = $this->get_nonce();
        $protected = [
            'alg'   => 'RS256',
            'nonce' => $nonce,
            'url'   => $url,
        ];

        if ($use_kid) {
            if ($this->kid === '') {
                throw new RuntimeException('ACME account URL is missing.');
            }
            $protected['kid'] = $this->kid;
        } else {
            $protected['jwk'] = $this->jwk;
        }

        $protected_encoded = self::b64url(wp_json_encode($protected, JSON_UNESCAPED_SLASHES));
        $payload_json = ($payload === null) ? '' : wp_json_encode($payload, JSON_UNESCAPED_SLASHES);
        if ($payload !== null && $payload_json === false) {
            throw new RuntimeException('Unable to encode the ACME request payload.');
        }
        $payload_encoded = ($payload === null) ? '' : self::b64url($payload_json);
        $signing_input = $protected_encoded . '.' . $payload_encoded;

        $signature = '';
        if (! openssl_sign($signing_input, $signature, $this->account_key, OPENSSL_ALGO_SHA256)) {
            throw new RuntimeException('Unable to sign the ACME request.');
        }

        $jws = [
            'protected' => $protected_encoded,
            'payload'   => $payload_encoded,
            'signature' => self::b64url($signature),
        ];

        $parts = wp_parse_url($url);
        if (! is_array($parts) || strtolower((string) ($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])
            || ! empty($parts['user']) || ! empty($parts['pass']) || ! empty($parts['fragment'])) {
            throw new RuntimeException('The ACME server returned an unsafe endpoint URL.');
        }

        $response = wp_remote_request($url, [
            'method'              => 'POST',
            'timeout'             => $this->timeout,
            'redirection'         => 0,
            'sslverify'           => true,
            'reject_unsafe_urls'  => true,
            'limit_response_size' => 524288,
            'headers'             => [
                'Content-Type' => 'application/jose+json',
                'Accept'       => $accept,
            ],
            'body'        => wp_json_encode($jws, JSON_UNESCAPED_SLASHES),
        ]);

        if (is_wp_error($response)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException('ACME request failed: ' . sanitize_text_field($response->get_error_message()));
        }

        $new_nonce = (string) wp_remote_retrieve_header($response, 'replay-nonce');
        $this->nonce = $new_nonce !== '' ? $new_nonce : '';

        if ($allow_bad_nonce_retry && (int) wp_remote_retrieve_response_code($response) === 400) {
            $body = json_decode(wp_remote_retrieve_body($response), true);
            if (is_array($body) && ($body['type'] ?? '') === 'urn:ietf:params:acme:error:badNonce') {
                $this->nonce = '';
                return $this->signed_request($url, $payload, $use_kid, $accept, false);
            }
        }

        return $response;
    }

    private function get_nonce(): string
    {
        if ($this->nonce !== '') {
            $nonce = $this->nonce;
            $this->nonce = '';
            return $nonce;
        }

        $directory = $this->get_directory();
        $nonce_url = (string) $directory['newNonce'];
        $parts = wp_parse_url($nonce_url);
        if (! is_array($parts) || strtolower((string) ($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])
            || ! empty($parts['user']) || ! empty($parts['pass']) || ! empty($parts['fragment'])) {
            throw new RuntimeException('The ACME server returned an unsafe nonce endpoint URL.');
        }

        $response = wp_remote_request($nonce_url, [
            'method'             => 'HEAD',
            'timeout'            => $this->timeout,
            'redirection'        => 0,
            'sslverify'          => true,
            'reject_unsafe_urls'  => true,
            'limit_response_size' => 1024,
        ]);

        if (is_wp_error($response)) {
            // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Exception message is internal plain text; escaped at the final output boundary.
            throw new RuntimeException('Unable to retrieve an ACME nonce: ' . sanitize_text_field($response->get_error_message()));
        }

        $nonce = (string) wp_remote_retrieve_header($response, 'replay-nonce');
        if ($nonce === '') {
            throw new RuntimeException('The ACME server did not return a replay nonce.');
        }
        return $nonce;
    }

    private function response_error($response, string $fallback): string
    {
        $body = json_decode(wp_remote_retrieve_body($response), true);
        if (is_array($body) && ! empty($body['detail'])) {
            return $fallback . ' ' . sanitize_text_field((string) $body['detail']);
        }
        return $fallback . ' HTTP ' . (int) wp_remote_retrieve_response_code($response) . '.';
    }

    public static function b64url(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }
}
