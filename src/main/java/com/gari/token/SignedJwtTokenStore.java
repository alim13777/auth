package com.gari.token;

import com.nimbusds.jose.*;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.json.JSONObject;
import spark.Request;

import java.text.ParseException;
import java.util.Date;
import java.util.Optional;

public class SignedJwtTokenStore implements TokenStore {


    private final JWSSigner signer;
    private final JWSVerifier verifier;
    private final String aud;
    private final JWSAlgorithm algorithm;

    public SignedJwtTokenStore(JWSSigner signer, JWSVerifier verifier, String aud, JWSAlgorithm algorithm) {
        this.signer = signer;
        this.verifier = verifier;
        this.aud = aud;
        this.algorithm = algorithm;
    }

    @Override
    public String create(Request request, Token token) {
        var username=token.getUsername();
        var exp= Date.from(token.getExpiry());
        var attr=new JSONObject();
        for(String k:token.getAttributes().keySet()){
            attr.put(k,(String)token.getAttributes().get(k));
        }
        var header=new JWSHeader.Builder(algorithm).build();
        var claims=new JWTClaimsSet.Builder().subject(username).expirationTime(exp).claim("attrs",attr.toString()).build();
        var jwt=new SignedJWT(header,claims);
        try{
            jwt.sign(signer);
            return jwt.serialize();
        }
        catch (JOSEException e) {
            throw new RuntimeException(e);
        }
    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

        try {
            var t = SignedJWT.parse(tokenId);
            t.verify(verifier);
            var claims=t.getJWTClaimsSet();
            var username=claims.getSubject();
            var exp=claims.getExpirationTime().toInstant();
            var token=new Token(username,exp);
            return Optional.of(token);
        }
        catch (JOSEException | ParseException e) {
            e.printStackTrace();
            return Optional.empty();
        }

    }

    @Override
    public void revoke(Request request, String tokenId) {

    }
}
