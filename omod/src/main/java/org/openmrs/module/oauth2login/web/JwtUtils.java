package org.openmrs.module.oauth2login.web;

import static org.jose4j.jwa.AlgorithmConstraints.ConstraintType.PERMIT;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.Map;
import java.util.Properties;

import org.apache.commons.io.FileUtils;
import org.apache.commons.lang3.StringUtils;
import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwk.JsonWebKey;
import org.jose4j.jwk.JsonWebKeySet;
import org.jose4j.jwk.VerificationJwkSelector;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.openmrs.api.APIException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.SignatureException;

/**
 * Provides utility methods for parsing and verifying JWT tokens
 */
public class JwtUtils {
	
	protected static final Logger log = LoggerFactory.getLogger(JwtUtils.class);
	
	public static final String OAUTH_PROP_KEY = "publicKey";
	
	public static final String OAUTH_PROP_KEY_FILE = "publicKeyFilename";
	
	public static final String OAUTH_PROP_KEYS_URL = "keysUrl";
	
	public static final String OAUTH_PROP_EXPECTED_ISSUER = "jwt.expectedIssuer";

	public static final String OAUTH_PROP_EXPECTED_AUDIENCE = "jwt.expectedAudience";

	public static final String OAUTH_PROP_EXPECTED_TOKEN_TYPE = "jwt.expectedTokenType";

	public static final String OAUTH_PROP_CLOCK_SKEW_SECONDS = "jwt.allowedClockSkewSeconds";

	public static final String OAUTH_PROP_JWKS_REFRESH_SECONDS = "jwt.jwksRefreshSeconds";

	public static final String OAUTH_PROP_STRICT_VALIDATION = "jwt.requireStrictValidation";

	public static final String OAUTH_PROP_LOGOUT_TOKEN_MAX_AGE_SECONDS = "jwt.logoutTokenMaxAgeSeconds";

	public static final String BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

	public static PublicKey localPublicKey = null;
	
	public static boolean keysInitialized = false;
	
	public static JsonWebKeySet remoteJsonWebKeySet = null;
	
	public static long remoteKeysLoadedAtMillis = 0L;

	public static final String[] SUPPORTED_ALGORITHMS = new String[] { AlgorithmIdentifiers.RSA_USING_SHA256,
	        AlgorithmIdentifiers.RSA_USING_SHA384, AlgorithmIdentifiers.RSA_USING_SHA512,
	        AlgorithmIdentifiers.RSA_PSS_USING_SHA256, AlgorithmIdentifiers.RSA_PSS_USING_SHA384,
	        AlgorithmIdentifiers.RSA_PSS_USING_SHA512 };
	
	/**
	 * Parses and verifies a JWT token
	 * 
	 * @param jwtToken the JWT token
	 * @param oauthProps oauth2 properties instance
	 * @return Claims object
	 * @throws Exception
	 */
	public static Claims parseAndVerifyToken(String jwtToken, Properties oauthProps) throws Exception {
		PublicKey effectiveKey = getPublicKey(jwtToken, oauthProps);
		if (effectiveKey == null) {
			throw new APIException("Unable to find public key to verify JWT token signatures");
		}
		
		validateAlgorithm(jwtToken);
		long allowedClockSkewSeconds = getLongProperty(oauthProps, OAUTH_PROP_CLOCK_SKEW_SECONDS, 0L);
		Claims claims = Jwts.parserBuilder().setAllowedClockSkewSeconds(allowedClockSkewSeconds).setSigningKey(effectiveKey)
		        .build().parseClaimsJws(jwtToken).getBody();
		validateClaims(claims, oauthProps);
		return claims;
	}

	public static Claims parseAndVerifyIdentityToken(String jwtToken, Properties oauthProps) throws Exception {
		Properties identityProperties = propertiesWithoutAccessTokenType(oauthProps);
		Claims claims = parseAndVerifyToken(jwtToken, identityProperties);
		if (StringUtils.isBlank(claims.getSubject())) {
			throw new APIException("OIDC ID token is missing the sub claim");
		}
		return claims;
	}

	public static Claims parseAndVerifyLogoutToken(String jwtToken, Properties oauthProps) throws Exception {
		if (oauthProps == null || StringUtils.isAnyBlank(getProperty(oauthProps, OAUTH_PROP_EXPECTED_ISSUER),
		    getProperty(oauthProps, OAUTH_PROP_EXPECTED_AUDIENCE))) {
			throw new APIException("OIDC logout validation requires issuer and audience");
		}
		Claims claims = parseAndVerifyToken(jwtToken, propertiesWithoutAccessTokenType(oauthProps));
		if (claims.getIssuedAt() == null || StringUtils.isBlank(claims.getId())) {
			throw new APIException("OIDC logout token is missing iat or jti");
		}
		if (StringUtils.isBlank(claims.getSubject()) && StringUtils.isBlank(claims.get("sid", String.class))) {
			throw new APIException("OIDC logout token is missing sid and sub");
		}
		if (claims.containsKey("nonce")) {
			throw new APIException("OIDC logout token must not contain a nonce");
		}
		Object eventsValue = claims.get("events");
		if (!(eventsValue instanceof Map) || !((Map<?, ?>) eventsValue).containsKey(BACKCHANNEL_LOGOUT_EVENT)) {
			throw new APIException("OIDC logout token is missing the back-channel logout event");
		}

		long now = System.currentTimeMillis();
		long skewMillis = getLongProperty(oauthProps, OAUTH_PROP_CLOCK_SKEW_SECONDS, 0L) * 1000L;
		long maxAgeMillis = getLongProperty(oauthProps, OAUTH_PROP_LOGOUT_TOKEN_MAX_AGE_SECONDS, 300L) * 1000L;
		long issuedAt = claims.getIssuedAt().getTime();
		if (issuedAt > now + skewMillis || now - issuedAt > maxAgeMillis + skewMillis) {
			throw new APIException("OIDC logout token is outside the accepted time window");
		}
		return claims;
	}

	private static Properties propertiesWithoutAccessTokenType(Properties oauthProps) {
		Properties properties = oauthProps == null ? new Properties() : (Properties) oauthProps.clone();
		properties.setProperty(OAUTH_PROP_STRICT_VALIDATION, "false");
		properties.remove(OAUTH_PROP_EXPECTED_TOKEN_TYPE);
		return properties;
	}

	private static void validateAlgorithm(String jwtToken) throws Exception {
		JsonWebSignature jws = new JsonWebSignature();
		jws.setAlgorithmConstraints(new AlgorithmConstraints(PERMIT, SUPPORTED_ALGORITHMS));
		jws.setCompactSerialization(jwtToken);
		// Accessing the algorithm after applying the constraints rejects alg=none,
		// HMAC and asymmetric algorithms outside the explicit RSA allow-list.
		jws.getAlgorithm();
	}

	private static void validateClaims(Claims claims, Properties oauthProps) {
		boolean strict = oauthProps != null
		        && Boolean.parseBoolean(oauthProps.getProperty(OAUTH_PROP_STRICT_VALIDATION, "false"));
		String expectedIssuer = getProperty(oauthProps, OAUTH_PROP_EXPECTED_ISSUER);
		String expectedAudience = getProperty(oauthProps, OAUTH_PROP_EXPECTED_AUDIENCE);
		String expectedTokenType = getProperty(oauthProps, OAUTH_PROP_EXPECTED_TOKEN_TYPE);

		if (strict && StringUtils.isAnyBlank(expectedIssuer, expectedAudience, expectedTokenType)) {
			throw new APIException("Strict JWT validation requires issuer, audience and token type");
		}
		if (strict && claims.getExpiration() == null) {
			throw new APIException("JWT access token is missing the exp claim");
		}
		if (strict && StringUtils.isBlank(claims.getSubject())) {
			throw new APIException("JWT access token is missing the sub claim");
		}
		if (StringUtils.isNotBlank(expectedIssuer) && !expectedIssuer.equals(claims.getIssuer())) {
			throw new APIException("JWT issuer does not match the configured identity provider");
		}
		if (StringUtils.isNotBlank(expectedAudience) && !hasAudienceOrAuthorizedParty(claims, expectedAudience)) {
			throw new APIException("JWT audience is not authorized for OpenMRS");
		}
		if (StringUtils.isNotBlank(expectedTokenType) && !expectedTokenType.equals(claims.get("typ", String.class))) {
			throw new APIException("JWT token type is not accepted for service-account authentication");
		}
		Date notBefore = claims.getNotBefore();
		if (strict && notBefore != null && claims.getExpiration() != null && !notBefore.before(claims.getExpiration())) {
			throw new APIException("JWT nbf claim must be before exp");
		}
	}

	private static boolean hasAudienceOrAuthorizedParty(Claims claims, String expectedAudience) {
		Object audience = claims.get("aud");
		if (expectedAudience.equals(audience)) {
			return true;
		}
		if (audience instanceof Collection && ((Collection<?>) audience).contains(expectedAudience)) {
			return true;
		}
		return expectedAudience.equals(claims.get("azp"));
	}

	private static String getProperty(Properties properties, String name) {
		return properties == null ? null : StringUtils.trimToNull(properties.getProperty(name));
	}

	private static long getLongProperty(Properties properties, String name, long defaultValue) {
		String value = getProperty(properties, name);
		if (value == null) {
			return defaultValue;
		}
		try {
			return Long.parseLong(value);
		}
		catch (NumberFormatException e) {
			throw new APIException("Invalid numeric OAuth2 property: " + name, e);
		}
	}

	/**
	 * Gets the public key based on the specified oauthProps properties. Lookup order is the oauth
	 * property, and then the configured file containing the key.
	 * 
	 * @param jwt the JWT token that will verified with the public key
	 * @param oauthProps Properties instance
	 * @return the public key
	 * @throws Exception
	 */
	public synchronized static PublicKey getPublicKey(String jwt, Properties oauthProps) throws Exception {
		long refreshMillis = getLongProperty(oauthProps, OAUTH_PROP_JWKS_REFRESH_SECONDS, 300L) * 1000L;
		boolean remoteKeysExpired = remoteJsonWebKeySet != null && refreshMillis > 0
		        && System.currentTimeMillis() - remoteKeysLoadedAtMillis >= refreshMillis;
		if (!keysInitialized || remoteKeysExpired) {
			String publicKeyTxt = null;
			if (StringUtils.isNotBlank(oauthProps.getProperty(OAUTH_PROP_KEY))) {
				log.info("Using public key specified via the oauth property named: " + OAUTH_PROP_KEY);
				
				publicKeyTxt = oauthProps.getProperty(OAUTH_PROP_KEY).trim();
			}
			
			if (StringUtils.isBlank(publicKeyTxt) && StringUtils.isNotBlank(oauthProps.getProperty(OAUTH_PROP_KEY_FILE))) {
				File file = Utils.getFileInAppDataDirectory(oauthProps.getProperty(OAUTH_PROP_KEY_FILE).trim());
				if (file.exists()) {
					log.info("Using public key from the file: " + file);
					
					publicKeyTxt = FileUtils.readFileToString(file, StandardCharsets.UTF_8).trim();
				} else {
					log.error("The oauth public key file doesn't exist -> " + file.getAbsolutePath());
				}
			}
			
			if (StringUtils.isNotBlank(publicKeyTxt)) {
				localPublicKey = stringToPublicKey(publicKeyTxt);
			}
			
			if (localPublicKey == null && StringUtils.isNotBlank(oauthProps.getProperty(OAUTH_PROP_KEYS_URL))) {
				loadRemoteKeys(oauthProps);
			}
			
			keysInitialized = true;
		}
		
		if (localPublicKey != null) {
			return localPublicKey;
		}
		
		if (remoteJsonWebKeySet != null) {
			PublicKey selected = selectRemoteKey(jwt, remoteJsonWebKeySet);
			if (selected != null)
				return selected;
			// A missing kid is the normal signal for Keycloak key rotation. Refresh
			// immediately once instead of waiting for the cache TTL.
			loadRemoteKeys(oauthProps);
			selected = selectRemoteKey(jwt, remoteJsonWebKeySet);
			if (selected != null)
				return selected;
			log.warn("Found no matching key to verify JWT tokens");
		}
		
		return null;
	}
	
	private static void loadRemoteKeys(Properties oauthProps) throws Exception {
		String keysUrl = getProperty(oauthProps, OAUTH_PROP_KEYS_URL);
		if (keysUrl == null) {
			remoteJsonWebKeySet = null;
			remoteKeysLoadedAtMillis = 0L;
			return;
		}
		String keys = HttpUtils.getJsonWebKeys(keysUrl);
		remoteJsonWebKeySet = new JsonWebKeySet(keys);
		remoteKeysLoadedAtMillis = System.currentTimeMillis();
	}

	private static PublicKey selectRemoteKey(String jwt, JsonWebKeySet keySet) throws Exception {
		JsonWebSignature jws = new JsonWebSignature();
		jws.setAlgorithmConstraints(new AlgorithmConstraints(PERMIT, SUPPORTED_ALGORITHMS));
		jws.setCompactSerialization(jwt);
		VerificationJwkSelector keySelector = new VerificationJwkSelector();
		JsonWebKey jwk = keySelector.select(jws, keySet.getJsonWebKeys());
		if (jwk == null)
			return null;
		jws.setKey(jwk.getKey());
		if (!jws.verifySignature()) {
			return null;
		}
		return (PublicKey) jwk.getKey();
	}

	/**
	 * Parses a base64 encoded string and creates a PublicKey object
	 * 
	 * @param publicKeyTxt public key String
	 * @return PublicKey object
	 * @throws Exception
	 */
	public static PublicKey stringToPublicKey(String publicKeyTxt) throws Exception {
		//TODO Support other key types other than RSA depending on the alg value in the token header
		KeyFactory keyFactory = KeyFactory.getInstance("RSA");
		X509EncodedKeySpec keySpec = new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyTxt));
		return keyFactory.generatePublic(keySpec);
	}
	
}
