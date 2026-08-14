package org.openmrs.module.oauth2login.web.filter;

import static org.mockito.Mockito.when;
import static org.openmrs.module.oauth2login.OAuth2LoginConstants.OAUTH_PROP_BEAN_NAME;
import static org.powermock.api.mockito.PowerMockito.mockStatic;

import java.util.Date;
import java.util.Properties;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.openmrs.api.context.Context;
import org.openmrs.module.oauth2login.web.JwtUtils;
import org.openmrs.module.oauth2login.web.OidcSessionRegistry;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.modules.junit4.PowerMockRunner;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.impl.DefaultClaims;

@RunWith(PowerMockRunner.class)
@PrepareForTest({ Context.class, JwtUtils.class, OidcSessionRegistry.class })
public class OAuth2BackChannelLogoutFilterTest {

	private OAuth2BackChannelLogoutFilter filter;

	@Before
	public void setUp() {
		mockStatic(Context.class);
		mockStatic(JwtUtils.class);
		mockStatic(OidcSessionRegistry.class);
		filter = new OAuth2BackChannelLogoutFilter();
	}

	@Test
	public void doFilter_shouldAcceptAValidSignedLogoutToken() throws Exception {
		Properties properties = new Properties();
		Claims claims = new DefaultClaims();
		claims.setId("logout-id");
		claims.setIssuedAt(new Date());
		claims.setSubject("subject");
		when(Context.getRegisteredComponent(OAUTH_PROP_BEAN_NAME, Properties.class)).thenReturn(properties);
		when(JwtUtils.parseAndVerifyLogoutToken("signed-token", properties)).thenReturn(claims);
		when(OidcSessionRegistry.invalidate(claims)).thenReturn(1);
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/openmrs/oauth2backchannellogout");
		request.addParameter(OAuth2BackChannelLogoutFilter.LOGOUT_TOKEN_PARAMETER, "signed-token");
		MockHttpServletResponse response = new MockHttpServletResponse();

		filter.doFilter(request, response, null);

		Assert.assertEquals(200, response.getStatus());
	}

	@Test
	public void doFilter_shouldRejectMissingTokenAndNonPostRequests() throws Exception {
		MockHttpServletResponse missingResponse = new MockHttpServletResponse();
		filter.doFilter(new MockHttpServletRequest("POST", "/openmrs/oauth2backchannellogout"), missingResponse, null);
		Assert.assertEquals(400, missingResponse.getStatus());

		MockHttpServletResponse getResponse = new MockHttpServletResponse();
		filter.doFilter(new MockHttpServletRequest("GET", "/openmrs/oauth2backchannellogout"), getResponse, null);
		Assert.assertEquals(405, getResponse.getStatus());
	}
}
