package cm.lightway.authentication.modules.auth.controller;

import cm.lightway.authentication.modules.auth.dto.MobileConsentRequest;
import cm.lightway.authentication.modules.auth.dto.MobileGoogleLoginRequest;
import cm.lightway.authentication.modules.auth.dto.LoginRequest;
import cm.lightway.authentication.modules.auth.dto.MobileLoginResponse;
import cm.lightway.authentication.modules.auth.dto.MobileRegisterRequest;
import cm.lightway.authentication.modules.auth.dto.MobileProfileRequest;
import cm.lightway.authentication.modules.auth.dto.MobileUserResponse;
import cm.lightway.authentication.modules.auth.security.GoogleIdTokenVerifierService;
import cm.lightway.authentication.modules.auth.security.GoogleIdTokenVerifierService.GoogleIdentity;
import cm.lightway.authentication.modules.auth.service.AuthService;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/auth/mobile")
public class MobileAuthController {
    private static final Logger logger = LoggerFactory.getLogger(MobileAuthController.class);

    private final AuthService authService;
    private final GoogleIdTokenVerifierService googleIdTokenVerifier;

    public MobileAuthController(
            AuthService authService,
            GoogleIdTokenVerifierService googleIdTokenVerifier) {
        this.authService = authService;
        this.googleIdTokenVerifier = googleIdTokenVerifier;
    }

    @PostMapping("/login")
    public ResponseEntity<MobileLoginResponse> loginWithPassword(
            @Valid @RequestBody LoginRequest request) {
        logger.info("Mobile password login request received");
        try {
            return ResponseEntity.ok(authService.loginMobile(request));
        } catch (ResponseStatusException exception) {
            logger.warn("Mobile password login rejected: status={}", exception.getStatusCode());
            throw exception;
        }
    }

    @PostMapping("/register")
    public ResponseEntity<MobileLoginResponse> registerWithPassword(
            @Valid @RequestBody MobileRegisterRequest request) {
        logger.info("Mobile password registration request received");
        try {
            return ResponseEntity.status(HttpStatus.CREATED).body(authService.registerMobile(request));
        } catch (ResponseStatusException exception) {
            logger.warn("Mobile password registration rejected: status={}", exception.getStatusCode());
            throw exception;
        }
    }

    @PostMapping("/google")
    public ResponseEntity<MobileLoginResponse> loginWithGoogle(
            @Valid @RequestBody MobileGoogleLoginRequest request) {
        logger.info("Mobile Google login request received");
        try {
            GoogleIdentity identity = googleIdTokenVerifier.verify(request.getIdToken());
            return ResponseEntity.ok(authService.loginOrRegisterMobileGoogle(identity));
        } catch (ResponseStatusException exception) {
            logger.warn("Mobile Google login rejected: status={}", exception.getStatusCode());
            throw exception;
        }
    }

    @GetMapping("/profile")
    public ResponseEntity<MobileUserResponse> getProfile(Authentication authentication) {
        return ResponseEntity.ok(authService.getMobileProfile(authentication.getName()));
    }

    @PostMapping("/consent")
    public ResponseEntity<MobileUserResponse> acceptConsent(
            Authentication authentication,
            @Valid @RequestBody MobileConsentRequest request) {
        return ResponseEntity.ok(authService.acceptMobileConsent(
                authentication.getName(),
                request.getVersion()
        ));
    }

    @PatchMapping("/profile")
    public ResponseEntity<MobileUserResponse> updateProfile(
            Authentication authentication,
            @Valid @RequestBody MobileProfileRequest request) {
        return ResponseEntity.ok(authService.updateMobileProfile(
                authentication.getName(),
                request.getDisplayName(),
                request.getVehicleType()
        ));
    }
}
