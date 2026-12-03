package cm.lightway.authentication.modules.auth.dto;

import java.util.UUID;

public record MobileUserResponse(
        UUID id,
        String name,
        String email,
        String photoUrl,
        String role,
        boolean profileCompleted,
        boolean consentGiven,
        String vehicleType) {
}
