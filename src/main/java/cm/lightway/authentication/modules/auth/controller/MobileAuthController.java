package cm.lightway.authentication.modules.auth.controller;

import cm.lightway.authentication.modules.auth.dto.MobileConsentRequest;
import cm.lightway.authentication.modules.auth.dto.MobileGoogleLoginRequest;
import cm.lightway.authentication.modules.auth.dto.MobileLoginResponse;
import cm.lightway.authentication.modules.auth.dto.MobileProfileRequest;
import cm.lightway.authentication.modules.auth.dto.MobileUserResponse;
import cm.lightway.authentication.modules.auth.security.GoogleIdTokenVerifierService;
import cm.lightway.authentication.modules.auth.security.GoogleIdTokenVerifierService.GoogleIdentity;
import cm.lightway.authentication.modules.auth.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth/mobile")
public class MobileAuthController {
    private final AuthService authService;
    private final GoogleIdTokenVerifierService googleIdTokenVerifier;

    public MobileAuthController(
            AuthService authService,
            GoogleIdTokenVerifierService googleIdTokenVerifier) {
        this.authService = authService;
        this.googleIdTokenVerifier = googleIdTokenVerifier;
    }

    @PostMapping("/google")
    public ResponseEntity<MobileLoginResponse> loginWithGoogle(
            @Valid @RequestBody MobileGoogleLoginRequest request) {
        GoogleIdentity identity = googleIdTokenVerifier.verify(request.getIdToken());
        return ResponseEntity.ok(authService.loginOrRegisterMobileGoogle(identity));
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
