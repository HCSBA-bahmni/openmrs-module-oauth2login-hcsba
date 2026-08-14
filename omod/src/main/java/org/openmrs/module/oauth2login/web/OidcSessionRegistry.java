package org.openmrs.module.oauth2login.web;

import java.util.Map;
import java.util.Properties;
import java.util.concurrent.ConcurrentHashMap;

import javax.servlet.http.HttpSession;

import org.apache.commons.lang3.StringUtils;
import org.openmrs.api.APIException;

import io.jsonwebtoken.Claims;

/**
 * Correlates a Keycloak client session with the servlet session created by OpenMRS.
 *
 * <p>The registry intentionally lives in memory: OpenMRS servlet sessions are local JVM
 * objects too. A clustered deployment must replace both with a shared session implementation.</p>
 */
public final class OidcSessionRegistry {

	private static final Map<String, SessionRegistration> SESSIONS = new ConcurrentHashMap<>();

	private static final Map<String, Long> PROCESSED_LOGOUT_TOKENS = new ConcurrentHashMap<>();

	private static final long REPLAY_CACHE_MILLIS = 60L * 60L * 1000L;

	private OidcSessionRegistry() {
	}

	public static void register(String idToken, HttpSession session, Properties oauthProperties) {
		if (session == null) {
			throw new APIException("OpenMRS did not create a servlet session for the OIDC login");
		}
		try {
			Claims claims = JwtUtils.parseAndVerifyIdentityToken(idToken, oauthProperties);
			String subject = StringUtils.trimToNull(claims.getSubject());
			String sid = StringUtils.trimToNull(claims.get("sid", String.class));
			if (subject == null) {
				throw new APIException("OIDC ID token is missing the sub claim");
			}
			pruneInvalidSessions();
			SESSIONS.put(session.getId(), new SessionRegistration(sid, subject, session));
		}
		catch (APIException e) {
			throw e;
		}
		catch (Exception e) {
			throw new APIException("Unable to register the OpenMRS OIDC session", e);
		}
	}

	/**
	 * Invalidates the session selected by sid, or every session for sub when sid is absent.
	 * Duplicate logout tokens are accepted idempotently but are never processed twice.
	 */
	public static int invalidate(Claims logoutClaims) {
		String tokenId = StringUtils.trimToNull(logoutClaims.getId());
		long now = System.currentTimeMillis();
		pruneReplayCache(now);
		if (PROCESSED_LOGOUT_TOKENS.putIfAbsent(tokenId, now) != null) {
			return 0;
		}

		String sid = StringUtils.trimToNull(logoutClaims.get("sid", String.class));
		String subject = StringUtils.trimToNull(logoutClaims.getSubject());
		int invalidated = 0;
		for (Map.Entry<String, SessionRegistration> entry : SESSIONS.entrySet()) {
			SessionRegistration registration = entry.getValue();
			boolean matches = sid != null ? sid.equals(registration.sid) : subject.equals(registration.subject);
			if (!matches || !SESSIONS.remove(entry.getKey(), registration)) {
				continue;
			}
			try {
				registration.session.invalidate();
				invalidated++;
			}
			catch (IllegalStateException ignored) {
				// The browser or local logout already invalidated this servlet session.
			}
		}
		return invalidated;
	}

	static void clearForTests() {
		SESSIONS.clear();
		PROCESSED_LOGOUT_TOKENS.clear();
	}

	private static void pruneInvalidSessions() {
		for (Map.Entry<String, SessionRegistration> entry : SESSIONS.entrySet()) {
			try {
				entry.getValue().session.getCreationTime();
			}
			catch (IllegalStateException ignored) {
				SESSIONS.remove(entry.getKey(), entry.getValue());
			}
		}
	}

	private static void pruneReplayCache(long now) {
		for (Map.Entry<String, Long> entry : PROCESSED_LOGOUT_TOKENS.entrySet()) {
			if (now - entry.getValue() > REPLAY_CACHE_MILLIS) {
				PROCESSED_LOGOUT_TOKENS.remove(entry.getKey(), entry.getValue());
			}
		}
	}

	private static final class SessionRegistration {

		private final String sid;

		private final String subject;

		private final HttpSession session;

		private SessionRegistration(String sid, String subject, HttpSession session) {
			this.sid = sid;
			this.subject = subject;
			this.session = session;
		}
	}
}
