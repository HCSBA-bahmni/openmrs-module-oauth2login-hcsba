/*
 * This Source Code Form is subject to the terms of the Mozilla Public License,
 * v. 2.0. If a copy of the MPL was not distributed with this file, You can
 * obtain one at http://mozilla.org/MPL/2.0/. OpenMRS is also distributed under
 * the terms of the Healthcare Disclaimer located at http://openmrs.org/license.
 */
package org.openmrs.module.oauth2login.web.controller;

import java.util.Properties;

import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;
import org.springframework.security.oauth2.client.OAuth2ClientContext;
import org.springframework.security.oauth2.client.OAuth2RestTemplate;
import org.springframework.security.oauth2.client.token.grant.code.AuthorizationCodeResourceDetails;

public class OAuth2BeanFactoryTest {

	@Test
	public void getOAuth2RestTemplate_shouldUseTheConfiguredHttpsRedirectBehindAProxy() {
		Properties props = new Properties();
		props.setProperty("clientId", "openmrs");
		props.setProperty("clientSecret", "secret");
		props.setProperty("accessTokenUri", "http://keycloak/token");
		props.setProperty("userAuthorizationUri", "https://sso.example/auth");
		props.setProperty("scope", "openid,profile,email");
		props.setProperty("redirectUri", "https://localhost/openmrs/oauth2login");

		OAuth2RestTemplate template = (OAuth2RestTemplate) new OAuth2BeanFactory().getOAuth2RestTemplate(props,
		    Mockito.mock(OAuth2ClientContext.class));
		AuthorizationCodeResourceDetails resource = (AuthorizationCodeResourceDetails) template.getResource();

		Assert.assertEquals("https://localhost/openmrs/oauth2login", resource.getPreEstablishedRedirectUri());
		Assert.assertFalse(resource.isUseCurrentUri());
	}
}
