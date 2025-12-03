package com.gari;

import spark.Filter;
import spark.Request;
import spark.Response;

import java.util.Set;

import static spark.Spark.halt;

public class CorsFilter implements Filter {

    private final Set<String> allowedOrigins;

    public CorsFilter(Set<String> allowedOrigins){
        this.allowedOrigins=allowedOrigins;
    }


    @Override
    public void handle(Request request, Response response) throws Exception {

        var origin=request.headers("Origin");
        if(origin!=null && allowedOrigins.contains(origin)){
            response.header("Access-Control-Allow-Origin",origin);
            response.header("Access-Control-Allow-Credentials","true");
        }

        if("OPTIONS".equals(request.requestMethod()) && request.headers().contains("Access-Control-Request-Method")){
            if(origin==null || !allowedOrigins.contains(origin)){
                halt(403);
            }
            response.header("Access-Control-Allow-Methods","GET,POST,PUT");
            response.header("Access-Control-Allow-Headers","Content-Type,Authorization");
            halt(204);
        }

    }
}
