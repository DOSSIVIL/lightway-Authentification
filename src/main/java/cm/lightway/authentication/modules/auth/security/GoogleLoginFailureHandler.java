package cm.lightway.authentication.modules.auth.security;

import java.io.IOException;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.stereotype.Component;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Component
public class GoogleLoginFailureHandler implements AuthenticationFailureHandler {
    private static final Logger logger =
            LoggerFactory.getLogger(GoogleLoginFailureHandler.class);

    private final String frontendUrl;

    public GoogleLoginFailureHandler(
            @Value("${app.auth.frontend-url}") String frontendUrl) {
        this.frontendUrl = frontendUrl.replaceAll("/+$", "");
    }

    @Override
    public void onAuthenticationFailure(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException exception) throws IOException, ServletException {
        String failureCode = exception instanceof OAuth2AuthenticationException oauthException
                ? oauthException.getError().getErrorCode()
                : exception.getClass().getSimpleName();
        String failureDescription =
                exception instanceof OAuth2AuthenticationException oauthException
                        ? oauthException.getError().getDescription()
                        : null;
        logger.warn(
                "Google OAuth authentication failed: {}{}",
                failureCode,
                failureDescription == null ? "" : " - " + failureDescription
        );
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Cache-Control", "no-store");
        response.sendRedirect(frontendUrl + "/login?oauth_error=google");
    }
}
