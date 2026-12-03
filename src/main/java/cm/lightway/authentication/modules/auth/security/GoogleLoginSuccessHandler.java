package cm.lightway.authentication.modules.auth.security;

import cm.lightway.authentication.modules.auth.dto.LoginResponse;
import cm.lightway.authentication.modules.auth.service.AuthService;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Component
public class GoogleLoginSuccessHandler implements AuthenticationSuccessHandler {
    private static final Logger logger =
            LoggerFactory.getLogger(GoogleLoginSuccessHandler.class);

    private final AuthService authService;
    private final OneTimeLoginCodeStore codeStore;
    private final String frontendUrl;

    public GoogleLoginSuccessHandler(
            AuthService authService,
            OneTimeLoginCodeStore codeStore,
            @Value("${app.auth.frontend-url}") String frontendUrl) {
        this.authService = authService;
        this.codeStore = codeStore;
        this.frontendUrl = frontendUrl.replaceAll("/+$", "");
    }

    @Override
    public void onAuthenticationSuccess(
            HttpServletRequest request,
            HttpServletResponse response,
            Authentication authentication) throws IOException, ServletException {
        OAuth2User googleUser = (OAuth2User) authentication.getPrincipal();
        String email = googleUser.getAttribute("email");
        Boolean emailVerified = googleUser.getAttribute("email_verified");
        String pictureUrl = googleUser.getAttribute("picture");

        try {
            LoginResponse login = authService.loginWithGoogle(
                    email,
                    Boolean.TRUE.equals(emailVerified),
                    pictureUrl
            );
            String code = codeStore.issue(login);
            response.setHeader("Referrer-Policy", "no-referrer");
            response.setHeader("Cache-Control", "no-store");
            response.sendRedirect(
                    frontendUrl + "/login?oauth_code="
                            + URLEncoder.encode(code, StandardCharsets.UTF_8)
            );
        } catch (ResponseStatusException exception) {
            logger.warn(
                    "Google sign-in rejected with status {}: {}",
                    exception.getStatusCode().value(),
                    exception.getReason()
            );
            response.setHeader("Referrer-Policy", "no-referrer");
            response.setHeader("Cache-Control", "no-store");
            response.sendRedirect(frontendUrl + "/login?oauth_error=account");
        }
    }
}
