package cm.lightway.authentication.modules.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public class MobileProfileRequest {
    @NotBlank
    @Size(max = 120)
    private String displayName;

    @Pattern(regexp = "CAR|MOTO|BUS|TAXI|TRUCK")
    private String vehicleType;

    public String getDisplayName() {
        return displayName;
    }

    public void setDisplayName(String displayName) {
        this.displayName = displayName;
    }

    public String getVehicleType() {
        return vehicleType;
    }

    public void setVehicleType(String vehicleType) {
        this.vehicleType = vehicleType;
    }
}
