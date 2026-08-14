package org.openmrs.module.oauth2login.web.filter;

import static org.openmrs.module.oauth2login.OAuth2LoginConstants.OAUTH_PROP_BEAN_NAME;

import java.io.IOException;
import java.util.Properties;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.apache.commons.lang3.StringUtils;
import org.openmrs.api.context.Context;
import org.openmrs.module.oauth2login.web.JwtUtils;
import org.openmrs.module.oauth2login.web.OidcSessionRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.jsonwebtoken.Claims;

/** Receives signed OpenID Connect Back-Channel Logout tokens from Keycloak. */
public class OAuth2BackChannelLogoutFilter implements Filter {

	private static final Logger log = LoggerFactory.getLogger(OAuth2BackChannelLogoutFilter.class);

	public static final String LOGOUT_TOKEN_PARAMETER = "logout_token";

	@Override
	public void init(FilterConfig filterConfig) {
		log.debug("Initializing OIDC back-channel logout filter");
	}

	@Override
	public void destroy() {
		log.debug("Destroying OIDC back-channel logout filter");
	}

	@Override
	public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
	        throws IOException, ServletException {
		HttpServletRequest httpRequest = (HttpServletRequest) request;
		HttpServletResponse httpResponse = (HttpServletResponse) response;
		if (!"POST".equalsIgnoreCase(httpRequest.getMethod())) {
			httpResponse.setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
			return;
		}

		String logoutToken = StringUtils.trimToNull(httpRequest.getParameter(LOGOUT_TOKEN_PARAMETER));
		if (logoutToken == null) {
			httpResponse.setStatus(HttpServletResponse.SC_BAD_REQUEST);
			return;
		}

		try {
			Properties properties = Context.getRegisteredComponent(OAUTH_PROP_BEAN_NAME, Properties.class);
			Claims claims = JwtUtils.parseAndVerifyLogoutToken(logoutToken, properties);
			int invalidated = OidcSessionRegistry.invalidate(claims);
			log.info("OIDC back-channel logout invalidated {} OpenMRS servlet session(s)", invalidated);
			httpResponse.setStatus(HttpServletResponse.SC_OK);
		}
		catch (Throwable error) {
			// Never log the token itself: it is signed security material.
			log.warn("Rejected an invalid OIDC back-channel logout request", error);
			httpResponse.setStatus(HttpServletResponse.SC_BAD_REQUEST);
		}
	}
}
