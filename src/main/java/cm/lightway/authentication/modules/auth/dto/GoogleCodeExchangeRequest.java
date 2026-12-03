package cm.lightway.authentication.modules.auth.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class GoogleCodeExchangeRequest {
    @NotBlank
    @Size(min = 40, max = 64)
    private String code;

    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }
}
