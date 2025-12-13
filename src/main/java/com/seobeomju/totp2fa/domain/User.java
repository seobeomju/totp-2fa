package com.seobeomju.totp2fa.domain;

import jakarta.persistence.*;

@Entity
@Table(name = "users") // DB 테이블 이름
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;  // PK

    @Column(nullable = false, unique = true)
    private String username;  // 로그인에 사용할 ID

    @Column(nullable = false, unique = true)
    private String email;     // 이메일

    @Column(nullable = false)
    private String passwordHash;  // BCrypt로 암호화된 비밀번호

    // AES-GCM 으로 암호화된 TOTP 시크릿(Base64)
    @Column(name = "totp_secret")
    private String totpSecret;

    @Column(nullable = false)
    private boolean twoFactorEnabled = false; // 2FA 켜짐 여부 (초기값 false)

    // 👇 JPA가 프록시 만들 때 필요해서 기본 생성자 필수
    protected User() {}

    // 편하게 쓰라고 만든 생성자
    public User(String username, String email, String passwordHash) {
        this.username = username;
        this.email = email;
        this.passwordHash = passwordHash;
        this.twoFactorEnabled = false;
    }

    // --- Getter / Setter들 ---

    public Long getId() {
        return id;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    public boolean isTwoFactorEnabled() {
        return twoFactorEnabled;
    }

    public void setTwoFactorEnabled(boolean twoFactorEnabled) {
        this.twoFactorEnabled = twoFactorEnabled;
    }

    public String getTotpSecret() {
        return totpSecret;
    }

    public void setTotpSecret(String totpSecret) {
        this.totpSecret = totpSecret;
    }
}

