package cm.lightway.authentication.modules.auth.dto;

public record MobileLoginResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        MobileUserResponse user) {
}
