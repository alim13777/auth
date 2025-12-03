package com.gari.token;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

public class Token {

    private final String username;

    private final  Instant expiry;

    private final Map<String,String> attributes;

    public Token(String username, Instant expiry) {
        this.username = username;
        this.expiry = expiry;
        this.attributes=new HashMap<>();
    }

    public String getUsername() {
        return username;
    }

    public Instant getExpiry() {
        return expiry;
    }

    public Map<String, String> getAttributes() {
        return attributes;
    }
}
