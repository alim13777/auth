package com.gari.token;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import spark.Request;

import java.net.MalformedURLException;
import java.net.URI;
import java.text.ParseException;
import java.util.Optional;

public class SignedJwtAccessTokenStore implements SecuredTokenStore{

    private final String issuer;
    private final String audience;
    private final JWSAlgorithm algorithm;
    private final JWKSource<SecurityContext> jwkSource;

    public SignedJwtAccessTokenStore(String issuer, String audience, JWSAlgorithm algorithm, URI jwkSetUri) throws MalformedURLException {
        this.issuer = issuer;
        this.audience = audience;
        this.algorithm = algorithm;
        this.jwkSource = new RemoteJWKSet<>(jwkSetUri.toURL());
    }


    @Override
    public String create(Request request, Token token) {
        return "";
    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

        var verifier=new DefaultJWTProcessor<>();
        var selector=new JWSVerificationKeySelector<>(JWSAlgorithm.ES256,jwkSource);
        verifier.setJWSKeySelector(selector);

        try {
            var claims=verifier.process(tokenId,null);
            if(!issuer.equals(claims.getIssuer())){
                return Optional.empty();
            }
            if(!claims.getAudience().contains(audience)){
                return Optional.empty();
            }
            var exp=claims.getExpirationTime().toInstant();
            var subject=claims.getSubject();
            var token=new Token(subject,exp);
            var sc=claims.getStringClaim("scope");
            token.getAttributes().put("scope",sc);
            return Optional.of(token);

        } catch (ParseException e) {
            throw new RuntimeException(e);
        } catch (BadJOSEException e) {
            throw new RuntimeException(e);
        } catch (JOSEException e) {
            throw new RuntimeException(e);
        }


    }

    @Override
    public void revoke(Request request, String tokenId) {

    }
}
