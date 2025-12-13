package com.seobeomju.totp2fa.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    // 비밀번호 암호화를 위해 앞으로 여기 PasswordEncoder를 쓸 거야.
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    // HTTP 보안 설정
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        http
                // H2 콘솔용 설정 (그대로 유지)
                .csrf(csrf -> csrf
                        .ignoringRequestMatchers("/h2-console/**")
                        .disable()
                )
                .headers(headers -> headers
                        .frameOptions(frame -> frame.disable())
                )
                .authorizeHttpRequests(auth -> auth
                        // 회원가입, 로그인 페이지, H2 콘솔은 모두 허용
                        .requestMatchers("/signup", "/login", "/h2-console/**",
                                "/css/**", "/js/**", "/images/**")
                        .permitAll()
                        // 그 외 나머지는 로그인 필요
                        .anyRequest().authenticated()
                )
                // 💡 여기서부터는 폼 로그인 활성화
                .formLogin(form -> form
                        .loginPage("/login")           // 우리가 만들 로그인 페이지
                        .loginProcessingUrl("/login")  // 폼이 POST 하는 주소 (기본값도 /login)
                        .defaultSuccessUrl("/home", true) // 로그인 성공 시 이동
                        .permitAll()
                )
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/login?logout")
                );

        return http.build();
    }
}
