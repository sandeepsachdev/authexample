package com.example.authexample.web;

import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

import com.example.authexample.auth.LoginUrls;

/** Gives every page the protocol-specific login URL and the protocol's name. */
@ControllerAdvice
public class LoginAdvice {

    private final LoginUrls loginUrls;

    public LoginAdvice(LoginUrls loginUrls) {
        this.loginUrls = loginUrls;
    }

    @ModelAttribute("loginUrl")
    public String loginUrl() {
        return loginUrls.login();
    }

    @ModelAttribute("authProtocol")
    public String authProtocol() {
        return loginUrls.protocolName();
    }
}
