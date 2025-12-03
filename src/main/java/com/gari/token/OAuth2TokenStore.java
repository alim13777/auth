package com.gari.token;

import org.json.JSONObject;
import spark.Request;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

public class OAuth2TokenStore implements SecuredTokenStore{

    private final URI introspectionEndPoint;
    private final String authorization;
    private final HttpClient client;


    public OAuth2TokenStore(URI introspectionEndPoint,String clientId,String clientSecret) {
        this.introspectionEndPoint = introspectionEndPoint;
        var credentials= URLEncoder.encode(clientId, StandardCharsets.UTF_8)+":"+URLEncoder.encode(clientSecret,StandardCharsets.UTF_8);
        this.authorization="Basic "+ Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
        this.client = HttpClient.newHttpClient();
    }


    @Override
    public String create(Request request, Token token) {
        throw new UnsupportedOperationException();
    }

    @Override
    public Optional<Token> read(Request request, String tokenId) {

//        if(!tokenId.matches("[\\x20-\\x7E]{1,1024}")){
//            return Optional.empty();
//        }
        var form="token="+URLEncoder.encode(tokenId,StandardCharsets.UTF_8);
        var req= HttpRequest.newBuilder().uri(introspectionEndPoint).header("Content-Type","application/x-www-form-urlencoded")
                .headers("Authorization",authorization)
                .POST(HttpRequest.BodyPublishers.ofString(form)).build();
        try {
            var response=client.send(req, HttpResponse.BodyHandlers.ofString());
            if(response.statusCode()==200){
                var json=new JSONObject(response.body());
                if(json.getBoolean("active")){
                    return processResponse(json);
                }
            }

        } catch (IOException | InterruptedException e) {
            throw new RuntimeException(e);
        }
        return Optional.empty();
    }

    private Optional<Token> processResponse(JSONObject json) {
        var exp= Instant.ofEpochSecond(json.getLong("exp"));
        var subject=json.getString("sub");
        var token=new Token(subject,exp);
        token.getAttributes().put("scope",json.getString("scope"));
        token.getAttributes().put("client_id",json.getString("client_id"));
        return Optional.of(token);
    }

    @Override
    public void revoke(Request request, String tokenId) {

    }
}
