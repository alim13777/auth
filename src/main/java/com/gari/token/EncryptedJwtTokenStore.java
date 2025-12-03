package com.gari.token;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.crypto.DirectEncrypter;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import spark.Request;

import javax.crypto.SecretKey;
import java.security.Key;
import java.util.Date;
import java.util.Optional;

public class EncryptedJwtTokenStore implements TokenStore {

    private final SecretKey key;

    public EncryptedJwtTokenStore(SecretKey key) {
        this.key = key;
    }

    @Override
    public String create(Request request, Token token) {

        var username = token.getUsername();
        var exp = token.getExpiry();
        var header = new JWEHeader(JWEAlgorithm.DIR, EncryptionMethod.A128CBC_HS256);
        var claims = new JWTClaimsSet.Builder().subject(username).expirationTime(Date.from(exp)).build();
        var ej = new EncryptedJWT(header, claims);
        DirectEncrypter enc = null;
        try {
            enc = new DirectEncrypter(key);
            ej.encrypt(enc);
            return ej.serialize();
        } catch (JOSEException e) {
            throw new RuntimeException(e);
        }


    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

        JWTClaimsSet claims=null;
        try {
            var jwt = EncryptedJWT.parse(tokenId);
            var decryptor = new DirectDecrypter(key);
            jwt.decrypt(decryptor);
            claims = jwt.getJWTClaimsSet();
        } catch (Exception e) {
            return Optional.empty();
        }
        var username = claims.getSubject();
        var exp = claims.getExpirationTime().toInstant();
        var token = new Token(username, exp);
        return Optional.of(token);

    }

    @Override
    public void revoke(Request request, String tokenId) {

    }
}
