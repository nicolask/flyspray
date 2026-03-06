<?php

use League\OAuth2\Client\Provider\AbstractProvider;
use League\OAuth2\Client\Token\AccessToken;
use League\OAuth2\Client\Entity\User;

/**
 * Keycloak OIDC provider for Flyspray OAuth login.
 *
 * Validates the OIDC ID token (RS256) returned by Keycloak, extracts user
 * claims, and maps them into the Flyspray OAuth user flow without making a
 * separate userinfo HTTP call.
 */
class KeycloakProvider extends AbstractProvider
{
    /** @var string Keycloak realm base URL, e.g. http://localhost:8081/realms/flyspray */
    public $issuerUrl = '';

    public $scopes = ['openid', 'email', 'profile'];

    public $scopeSeparator = ' ';

    public $authorizationHeader = 'Bearer';

    /**
     * Client authentication method for the token endpoint.
     * 'basic' → Authorization: Basic header (client_secret_basic, RFC 6749 §2.3.1)
     * 'post'  → credentials in POST body  (client_secret_post)
     */
    public $tokenAuth = 'basic';

    /** @var array|null Validated ID token claims, set by validateIdToken() */
    private $idTokenClaims = null;

    // -------------------------------------------------------------------------
    // Abstract method implementations
    // -------------------------------------------------------------------------

    public function urlAuthorize()
    {
        return $this->issuerUrl . '/protocol/openid-connect/auth';
    }

    public function urlAccessToken()
    {
        return $this->issuerUrl . '/protocol/openid-connect/token';
    }

    public function urlUserDetails(AccessToken $token)
    {
        // Required by abstract contract; not called because getUserDetails() is overridden.
        return $this->issuerUrl . '/protocol/openid-connect/userinfo';
    }

    public function userDetails($response, AccessToken $token)
    {
        // Required by abstract contract; not called because getUserDetails() is overridden.
        return new User();
    }

    // -------------------------------------------------------------------------
    // State / CSRF protection
    // -------------------------------------------------------------------------

    /**
     * Override to persist the generated state in an HttpOnly cookie so we can
     * validate it on the callback.  Using a cookie (rather than the PHP session)
     * avoids relying on session_write_close() timing around the raw header()+exit
     * redirect used in scripts/oauth.php, and is guaranteed to be sent back by
     * the browser when Keycloak redirects back.
     */
    public function getAuthorizationUrl($options = [])
    {
        $url = parent::getAuthorizationUrl($options);
        // HttpOnly, path=/, no domain restriction, session lifetime (expires=0).
        setcookie('kc_oauth_state', $this->state, 0, '/', '', false, true);
        return $url;
    }

    /**
     * Override to:
     *  1. Validate the CSRF state (cookie-based).
     *  2. Exchange the authorization code for tokens via file_get_contents,
     *     bypassing Guzzle 3.x which is incompatible with PHP 8 (curl_init()
     *     returns a CurlHandle object, not a resource, so is_resource() fails).
     *  3. Validate the OIDC ID token.
     *  4. Return an AccessToken.
     */
    public function getAccessToken($grant = 'authorization_code', $params = [])
    {
        // --- State / CSRF check ---
        $cookieState  = isset($_COOKIE['kc_oauth_state']) ? $_COOKIE['kc_oauth_state'] : '';
        $requestState = isset($_GET['state'])             ? $_GET['state']             : '';

        if (!$cookieState) {
            throw new \Exception('OAuth state cookie missing – browser may not be sending cookies.');
        }
        if (!hash_equals($cookieState, $requestState)) {
            throw new \Exception('OAuth state mismatch – possible CSRF attack.');
        }
        setcookie('kc_oauth_state', '', time() - 3600, '/', '', false, true);

        // --- Token exchange (no Guzzle) ---
        // Per RFC 6749 §2.3.1: when using Basic auth, client_id MUST NOT
        // also appear in the request body.
        if ($this->tokenAuth === 'post') {
            $postData = http_build_query([
                'grant_type'    => 'authorization_code',
                'code'          => $params['code'] ?? '',
                'redirect_uri'  => $this->redirectUri,
                'client_id'     => $this->clientId,
                'client_secret' => $this->clientSecret,
            ], '', '&');
            $extraHeader = '';
        } else {
            // 'basic' (default)
            $postData = http_build_query([
                'grant_type'   => 'authorization_code',
                'code'         => $params['code'] ?? '',
                'redirect_uri' => $this->redirectUri,
            ], '', '&');
            $extraHeader = 'Authorization: Basic '
                . base64_encode($this->clientId . ':' . $this->clientSecret) . "\r\n";
        }

        $opts = [
            'http' => [
                'method'        => 'POST',
                'header'        => "Content-Type: application/x-www-form-urlencoded\r\n" . $extraHeader,
                'content'       => $postData,
                'ignore_errors' => true,
            ]
        ];
        $ctx = stream_context_create($opts);
        $body = file_get_contents($this->urlAccessToken(), false, $ctx);

        if ($body === false) {
            throw new \Exception('Failed to reach Keycloak token endpoint: ' . $this->urlAccessToken());
        }

        $result = json_decode($body, true);
        if (!is_array($result)) {
            throw new \Exception('Invalid JSON response from Keycloak token endpoint.');
        }
        if (!empty($result['error'])) {
            throw new \Exception('Keycloak token error: ' . $result['error']
                . (isset($result['error_description']) ? ' – ' . $result['error_description'] : ''));
        }

        // --- ID token validation ---
        if (empty($result['id_token'])) {
            throw new \Exception('Keycloak did not return an id_token.');
        }
        $this->validateIdToken($result['id_token']);

        return new AccessToken($result);
    }

    // -------------------------------------------------------------------------
    // ID token validation
    // -------------------------------------------------------------------------

    /**
     * Validate the JWT id_token: parse, check claims, fetch JWKS, verify RS256 signature.
     *
     * @param string $jwt  Raw JWT string
     */
    private function validateIdToken($jwt)
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new \Exception('Invalid JWT format.');
        }

        list($headerB64, $payloadB64, $signatureB64) = $parts;

        $header  = json_decode($this->base64urlDecode($headerB64), true);
        $payload = json_decode($this->base64urlDecode($payloadB64), true);

        if (!is_array($header) || !is_array($payload)) {
            throw new \Exception('JWT header or payload could not be decoded.');
        }

        if (!isset($header['alg']) || $header['alg'] !== 'RS256') {
            throw new \Exception('Unsupported JWT algorithm: ' . (isset($header['alg']) ? $header['alg'] : 'none'));
        }

        // --- Claim validation ---
        if (!isset($payload['iss']) || $payload['iss'] !== $this->issuerUrl) {
            throw new \Exception('JWT issuer mismatch.');
        }

        $aud = isset($payload['aud']) ? $payload['aud'] : [];
        if (is_string($aud)) {
            $aud = [$aud];
        }
        if (!in_array($this->clientId, $aud, true)) {
            throw new \Exception('JWT audience does not include this client.');
        }

        if (!isset($payload['exp']) || $payload['exp'] <= time()) {
            throw new \Exception('JWT has expired.');
        }

        // --- Signature verification ---
        $kid  = isset($header['kid']) ? $header['kid'] : null;
        $pem  = $this->fetchSigningKey($kid);
        $data = $headerB64 . '.' . $payloadB64;
        $sig  = $this->base64urlDecode($signatureB64);

        if (openssl_verify($data, $sig, $pem, OPENSSL_ALGO_SHA256) !== 1) {
            throw new \Exception('JWT signature verification failed.');
        }

        $this->idTokenClaims = $payload;
    }

    /**
     * Fetch the JWKS from Keycloak and return the PEM for the key matching $kid.
     *
     * @param string|null $kid  Key ID from the JWT header
     * @return string           PEM-encoded public key
     */
    private function fetchSigningKey($kid)
    {
        $jwksUrl  = $this->issuerUrl . '/protocol/openid-connect/certs';
        $jwksJson = file_get_contents($jwksUrl);
        if ($jwksJson === false) {
            throw new \Exception('Failed to fetch JWKS from ' . $jwksUrl);
        }

        $jwks = json_decode($jwksJson, true);
        if (!isset($jwks['keys']) || !is_array($jwks['keys'])) {
            throw new \Exception('Invalid JWKS response.');
        }

        foreach ($jwks['keys'] as $k) {
            $kty = isset($k['kty']) ? $k['kty'] : '';
            $use = isset($k['use']) ? $k['use'] : 'sig';
            $keyKid = isset($k['kid']) ? $k['kid'] : null;

            if ($kty !== 'RSA' || $use !== 'sig') {
                continue;
            }
            if ($kid !== null && $keyKid !== $kid) {
                continue;
            }

            return $this->jwkToPem($k);
        }

        throw new \Exception('No matching RSA signing key found in JWKS (kid=' . $kid . ').');
    }

    /**
     * Convert an RSA JWK to a PEM SubjectPublicKeyInfo string using pure PHP
     * ASN.1 / DER encoding.
     *
     * @param array $key  JWK array with 'n' and 'e' fields (base64url-encoded)
     * @return string     PEM public key
     */
    private function jwkToPem(array $key)
    {
        if (empty($key['n']) || empty($key['e'])) {
            throw new \Exception('JWK is missing n or e parameters.');
        }

        $n = $this->base64urlDecode($key['n']);
        $e = $this->base64urlDecode($key['e']);

        // DER-encode RSAPublicKey ::= SEQUENCE { INTEGER n, INTEGER e }
        $rsaPublicKey = $this->derSeq($this->derInt($n) . $this->derInt($e));

        // AlgorithmIdentifier for rsaEncryption (OID 1.2.840.113549.1.1.1, NULL params)
        $algoId = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

        // BIT STRING wrapping RSAPublicKey (leading 0x00 = no unused bits)
        $bitString = "\x03" . $this->derLen(strlen($rsaPublicKey) + 1) . "\x00" . $rsaPublicKey;

        // SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }
        $spki = $this->derSeq($algoId . $bitString);

        return "-----BEGIN PUBLIC KEY-----\n"
             . chunk_split(base64_encode($spki), 64, "\n")
             . "-----END PUBLIC KEY-----\n";
    }

    // -------------------------------------------------------------------------
    // User details from ID token (no extra HTTP call)
    // -------------------------------------------------------------------------

    /**
     * Build the League User entity from the already-validated ID token claims.
     */
    public function getUserDetails(AccessToken $token)
    {
        if ($this->idTokenClaims === null) {
            throw new \Exception('ID token claims are not available; call getAccessToken() first.');
        }

        $user = new User();
        $user->uid      = isset($this->idTokenClaims['sub'])                ? $this->idTokenClaims['sub']                : null;
        $user->email    = isset($this->idTokenClaims['email'])               ? $this->idTokenClaims['email']              : null;
        $user->nickname = isset($this->idTokenClaims['preferred_username'])  ? $this->idTokenClaims['preferred_username'] : null;
        $user->name     = isset($this->idTokenClaims['name'])                ? $this->idTokenClaims['name']               : null;

        return $user;
    }

    // -------------------------------------------------------------------------
    // ASN.1 / DER helpers
    // -------------------------------------------------------------------------

    private function base64urlDecode($data)
    {
        $data = str_replace(['-', '_'], ['+', '/'], $data);
        $pad  = strlen($data) % 4;
        if ($pad) {
            $data .= str_repeat('=', 4 - $pad);
        }
        return base64_decode($data);
    }

    /** DER INTEGER encoding (prepends 0x00 if the high bit is set). */
    private function derInt($bytes)
    {
        if (ord($bytes[0]) > 0x7f) {
            $bytes = "\x00" . $bytes;
        }
        return "\x02" . $this->derLen(strlen($bytes)) . $bytes;
    }

    /** DER SEQUENCE encoding. */
    private function derSeq($contents)
    {
        return "\x30" . $this->derLen(strlen($contents)) . $contents;
    }

    /** DER length encoding (short or long form). */
    private function derLen($len)
    {
        if ($len < 128) {
            return chr($len);
        }
        if ($len < 256) {
            return "\x81" . chr($len);
        }
        return "\x82" . chr($len >> 8) . chr($len & 0xff);
    }
}
