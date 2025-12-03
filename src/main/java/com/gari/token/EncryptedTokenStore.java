package com.gari.token;

import software.pando.crypto.nacl.SecretBox;
import spark.Request;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Optional;

public class EncryptedTokenStore implements TokenStore{

    private final TokenStore delegate;
    private final Key key;

    public EncryptedTokenStore(TokenStore delegate, Key key) {
        this.delegate = delegate;
        this.key = key;
    }

    @Override
    public String create(Request request, Token token) {
        var tokenId=delegate.create(request,token);
        return String.valueOf(SecretBox.encrypt(key,tokenId));
    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

        var token=SecretBox.fromString(tokenId);
        var realToken=token.decryptToString(key);
        return delegate.read(request,realToken);

    }

    @Override
    public void revoke(Request request, String tokenId) {

    }
}
