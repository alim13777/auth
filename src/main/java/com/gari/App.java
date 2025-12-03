package com.gari;


import com.gari.controller.SpaceController;
import com.gari.controller.TokenController;
import com.gari.controller.UserController;
import com.gari.token.HmacTokenStore;
import com.gari.token.JsonTokenStore;
import com.gari.token.OAuth2TokenStore;
import com.gari.token.SignedJwtTokenStore;
import com.google.common.util.concurrent.RateLimiter;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import org.dalesbred.Database;
import org.postgresql.ds.PGSimpleDataSource;
import spark.Service;
import spark.Spark;

import javax.crypto.SecretKey;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.util.Set;

import static spark.Spark.*;

public class App
{

    public static void main(String[] args) throws URISyntaxException, IOException, KeyStoreException, UnrecoverableKeyException, NoSuchAlgorithmException, CertificateException, JOSEException {


        port(args.length>0?Integer.parseInt(args[0]): Service.SPARK_DEFAULT_PORT);

        staticFiles.location("/public");

        secure("localhost.p12","changeit",null,null);
        var ds=new PGSimpleDataSource();
        ds.setDatabaseName("natter");
        ds.setPassword("alim@110");
        ds.setUser("postgres");
        var database = Database.forDataSource(ds);
        createTables(database);

        var rateLimiter= RateLimiter.create(2.0d);

        var store=KeyStore.getInstance("PKCS12");
        store.load(new FileInputStream("hmac-token"),"changeit".toCharArray());
        var key=store.getKey("hmac-key","changeit".toCharArray());

        var jsonTokenStore=new JsonTokenStore();
        var hamCTokenStore=new HmacTokenStore(key,jsonTokenStore);

        var introspectionUri= URI.create("http://localhost:8080/realms/master/protocol/openid-connect/token/introspect");
        var oauthTokenStore=new OAuth2TokenStore(introspectionUri,"test","aVDSWJfp9Fu5kRJn83ADwB38S72mSSPB");

        var signer= new MACSigner((SecretKey)key);
        var verifier= new MACVerifier((SecretKey)key);
        var jwyTokenStore=new SignedJwtTokenStore(signer,verifier,"https://localhost:4567", JWSAlgorithm.HS256);

        var spaceController=new SpaceController(database);
        var userController=new UserController(database);
        var tokenController=new TokenController(oauthTokenStore,database);

        Spark.before((req,res)->{
            if("POST".equals(req.requestMethod()) && !"application/json".equals(req.headers("Content-Type")))halt(400,"no valid content type");
            if(!rateLimiter.tryAcquire()){
                res.header("ReTry-After","2");
                halt(429);
            }

        });

        before(new CorsFilter(Set.of("https://localhost:9999")));
        before(tokenController::authenticate);
        before("/spaces",tokenController::requireAuthentication);
        before("/spaces",tokenController.requireScope("POST","create_space"));
        post("/spaces",spaceController::createSpace);
        post("/users",userController::createUser);

        before("/sessions",tokenController.requireScope("POST","full_access"));
        post("/sessions",tokenController::login);
        delete("/sessions",tokenController::logout);

        Spark.exception(IllegalArgumentException.class,(e,req,res)->{
            res.body(e.getMessage());
            res.status(400);
        });
        Spark.exception(RuntimeException.class,(e,req,res)->{
            res.body(e.getMessage());
            res.status(500);
        });
        afterAfter((req,res)->{
                res.header("X-XSS-Protection","0");
                res.header("X-Content-Type-Options","nosniff");
                res.header("X-Frame-Options","DENY");
                res.header("Cache-Control","no-store");
                res.header("Content-Type","application/json");
                res.header("Content-Security-Policy","default-src 'none';frame-ancestors 'none',sandbox");
        });

    }

    private static void createTables(Database database) throws URISyntaxException, IOException {

        var path= Paths.get(App.class.getResource("/schema.sql").toURI());
        database.update(Files.readString(path));

    }

}
