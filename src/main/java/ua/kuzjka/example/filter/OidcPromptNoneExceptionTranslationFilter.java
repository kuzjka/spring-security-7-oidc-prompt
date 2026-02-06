/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 *
 * This file contains excerpts from the source code of Spring Security Project
 * (https://www.springframework.org/security).
 */

package ua.kuzjka.example.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.log.LogMessage;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AuthorizationCodeRequestAuthenticationConverter;
import org.springframework.security.web.DefaultRedirectStrategy;
import org.springframework.security.web.RedirectStrategy;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * This filter is intended to be inserted between Spring Security {@code ExceptionTranslationFilter} and
 * {@code AuthorizationFilter} to intercept {@code AuthenticationException} and handle it in case
 * OIDC prompt=none parameter is set.
 */
public class OidcPromptNoneExceptionTranslationFilter extends OncePerRequestFilter {
    private static final String OIDC_LOGIN_REQUIRED_ERROR_CODE = "login_required";

    private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();
    private final RequestMatcher authorizationEndpointMatcher;

    private AuthenticationConverter authenticationConverter;

    public OidcPromptNoneExceptionTranslationFilter(String authorizationEndpointUri) {
        this.authorizationEndpointMatcher = createDefaultRequestMatcher(authorizationEndpointUri);
        this.authenticationConverter = new OAuth2AuthorizationCodeRequestAuthenticationConverter();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (!this.authorizationEndpointMatcher.matches(request)) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            // Get the pre-validated authorization code request (if available),
            // which was set by OAuth2AuthorizationCodeRequestValidatingFilter
            Authentication authentication = (Authentication) request
                    .getAttribute(OAuth2AuthorizationCodeRequestAuthenticationToken.class.getName());
            if (authentication == null) {
                authentication = this.authenticationConverter.convert(request);
            }

            if (!(authentication instanceof OAuth2AuthorizationCodeRequestAuthenticationToken authorizationCodeRequestAuthentication
                    && authorizationCodeRequestAuthentication.getScopes().contains(OidcScopes.OPENID))) {
                filterChain.doFilter(request, response);
                return;
            }

            Set<String> promptValues = Collections.emptySet();
            String prompt = (String) authorizationCodeRequestAuthentication.getAdditionalParameters().get("prompt");
            if (StringUtils.hasText(prompt)) {
                promptValues = new HashSet<>(Arrays.asList(StringUtils.delimitedListToStringArray(prompt, " ")));
            }

            if (promptValues.contains("none")) {
                try {
                    filterChain.doFilter(request, response);
                } catch (AccessDeniedException e) {
                    OAuth2Error error = new OAuth2Error(OIDC_LOGIN_REQUIRED_ERROR_CODE);
                    throw new OAuth2AuthorizationCodeRequestAuthenticationException(error, e, authorizationCodeRequestAuthentication);
                }
            }
        } catch (OAuth2AuthenticationException ex) {
            if (this.logger.isTraceEnabled()) {
                this.logger.trace(LogMessage.format("Authorization request failed: %s", ex.getError()), ex);
            }
            // handle with OAuth2AuthorizationEndpointFilter authenticationFailureHandler
            OAuth2AuthorizationCodeRequestAuthenticationException authorizationCodeRequestAuthenticationException = (OAuth2AuthorizationCodeRequestAuthenticationException) ex;
            OAuth2Error error = authorizationCodeRequestAuthenticationException.getError();
            OAuth2AuthorizationCodeRequestAuthenticationToken authorizationCodeRequestAuthentication = authorizationCodeRequestAuthenticationException
                    .getAuthorizationCodeRequestAuthentication();

            if (authorizationCodeRequestAuthentication == null
                    || !StringUtils.hasText(authorizationCodeRequestAuthentication.getRedirectUri())) {
                response.sendError(HttpStatus.BAD_REQUEST.value(), error.toString());
                return;
            }

            if (this.logger.isTraceEnabled()) {
                this.logger.trace("Redirecting to client with error");
            }

            UriComponentsBuilder uriBuilder = UriComponentsBuilder
                    .fromUriString(authorizationCodeRequestAuthentication.getRedirectUri())
                    .queryParam(OAuth2ParameterNames.ERROR, error.getErrorCode());
            if (StringUtils.hasText(error.getDescription())) {
                uriBuilder.queryParam(OAuth2ParameterNames.ERROR_DESCRIPTION,
                        UriUtils.encode(error.getDescription(), StandardCharsets.UTF_8));
            }
            if (StringUtils.hasText(error.getUri())) {
                uriBuilder.queryParam(OAuth2ParameterNames.ERROR_URI,
                        UriUtils.encode(error.getUri(), StandardCharsets.UTF_8));
            }
            if (StringUtils.hasText(authorizationCodeRequestAuthentication.getState())) {
                uriBuilder.queryParam(OAuth2ParameterNames.STATE,
                        UriUtils.encode(authorizationCodeRequestAuthentication.getState(), StandardCharsets.UTF_8));
            }
            // build(true) -> Components are explicitly encoded
            String redirectUri = uriBuilder.build(true).toUriString();
            this.redirectStrategy.sendRedirect(request, response, redirectUri);
        }
    }

    private static RequestMatcher createDefaultRequestMatcher(String authorizationEndpointUri) {
        RequestMatcher authorizationRequestGetMatcher = PathPatternRequestMatcher.withDefaults()
                .matcher(HttpMethod.GET, authorizationEndpointUri);
        RequestMatcher authorizationRequestPostMatcher = PathPatternRequestMatcher.withDefaults()
                .matcher(HttpMethod.POST, authorizationEndpointUri);
        RequestMatcher authorizationConsentMatcher = createAuthorizationConsentMatcher(authorizationEndpointUri);
        RequestMatcher authorizationRequestMatcher = new OrRequestMatcher(authorizationRequestGetMatcher,
                new AndRequestMatcher(authorizationRequestPostMatcher,
                        new NegatedRequestMatcher(authorizationConsentMatcher)));
        return new OrRequestMatcher(authorizationRequestMatcher, authorizationConsentMatcher);
    }

    private static RequestMatcher createAuthorizationConsentMatcher(String authorizationEndpointUri) {
        final RequestMatcher authorizationConsentPostMatcher = PathPatternRequestMatcher.withDefaults()
                .matcher(HttpMethod.POST, authorizationEndpointUri);
        return (request) -> authorizationConsentPostMatcher.matches(request)
                && request.getParameter(OAuth2ParameterNames.RESPONSE_TYPE) == null
                && request.getParameter(OAuth2ParameterNames.REQUEST_URI) == null
                && request.getParameter(OAuth2ParameterNames.REDIRECT_URI) == null
                && request.getParameter(PkceParameterNames.CODE_CHALLENGE) == null
                && request.getParameter(PkceParameterNames.CODE_CHALLENGE_METHOD) == null;
    }
}
