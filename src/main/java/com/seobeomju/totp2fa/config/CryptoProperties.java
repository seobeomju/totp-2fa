package com.seobeomju.totp2fa.config;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "app.crypto")
public class CryptoProperties {

    /**
     * Base64 인코딩된 AES 키 문자열
     * (application.yml 의 app.crypto.totp-secret-key)
     */
    private String totpSecretKey;
}
