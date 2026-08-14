package org.openmrs.module.oauth2login.web;

import static org.mockito.Mockito.when;
import static org.powermock.api.mockito.PowerMockito.mockStatic;

import java.util.Properties;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.powermock.core.classloader.annotations.PrepareForTest;
import org.powermock.modules.junit4.PowerMockRunner;
import org.springframework.mock.web.MockHttpSession;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.impl.DefaultClaims;

@RunWith(PowerMockRunner.class)
@PrepareForTest({ JwtUtils.class })
public class OidcSessionRegistryTest {

	@Before
	public void setUp() {
		mockStatic(JwtUtils.class);
		OidcSessionRegistry.clearForTests();
	}

	@After
	public void tearDown() {
		OidcSessionRegistry.clearForTests();
	}

	@Test
	public void invalidate_shouldDestroyOnlyTheServletSessionMatchingSid() throws Exception {
		Properties properties = new Properties();
		MockHttpSession matching = register("id-one", "subject", "sid-one", properties);
		MockHttpSession different = register("id-two", "subject", "sid-two", properties);

		Claims logout = logoutClaims("logout-one", "subject", "sid-one");
		Assert.assertEquals(1, OidcSessionRegistry.invalidate(logout));
		assertInvalid(matching);
		Assert.assertTrue(different.getCreationTime() > 0);
	}

	@Test
	public void invalidate_shouldDestroyAllSubjectSessionsWhenSidIsAbsentAndRejectReplay() throws Exception {
		Properties properties = new Properties();
		MockHttpSession first = register("id-one", "subject", "sid-one", properties);
		MockHttpSession second = register("id-two", "subject", "sid-two", properties);

		Claims logout = logoutClaims("logout-subject", "subject", null);
		Assert.assertEquals(2, OidcSessionRegistry.invalidate(logout));
		Assert.assertEquals(0, OidcSessionRegistry.invalidate(logout));
		assertInvalid(first);
		assertInvalid(second);
	}

	private MockHttpSession register(String token, String subject, String sid, Properties properties) throws Exception {
		Claims identityClaims = new DefaultClaims();
		identityClaims.setSubject(subject);
		identityClaims.put("sid", sid);
		when(JwtUtils.parseAndVerifyIdentityToken(token, properties)).thenReturn(identityClaims);
		MockHttpSession session = new MockHttpSession();
		OidcSessionRegistry.register(token, session, properties);
		return session;
	}

	private Claims logoutClaims(String tokenId, String subject, String sid) {
		Claims claims = new DefaultClaims();
		claims.setId(tokenId);
		claims.setSubject(subject);
		if (sid != null) {
			claims.put("sid", sid);
		}
		return claims;
	}

	private void assertInvalid(MockHttpSession session) {
		try {
			session.getCreationTime();
			Assert.fail("Expected the servlet session to be invalidated");
		}
		catch (IllegalStateException expected) {
			// Expected.
		}
	}
}
