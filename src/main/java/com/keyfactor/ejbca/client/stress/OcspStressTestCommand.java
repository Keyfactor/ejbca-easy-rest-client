/*************************************************************************
 *                                                                       *
 *  Keyfactor Community                                                  *
 *                                                                       *
 *  This software is free software; you can redistribute it and/or       *
 *  modify it under the terms of the GNU Lesser General Public           *
 *  License as published by the Free Software Foundation; either         *
 *  version 2.1 of the License, or any later version.                    *
 *                                                                       *
 *  See terms of license at gnu.org.                                     *
 *                                                                       *
 *************************************************************************/
package com.keyfactor.ejbca.client.stress;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.Serial;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Consumer;

import org.apache.http.HttpEntity;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.http.entity.ByteArrayEntity;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.util.EntityUtils;
import org.apache.log4j.Logger;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.CertException;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.SingleResp;
import org.bouncycastle.cert.ocsp.UnknownStatus;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentVerifierProvider;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.util.encoders.Base64;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

import com.keyfactor.ejbca.client.ErceCommandBase;
import com.keyfactor.util.CertTools;
import com.keyfactor.util.crypto.algorithm.AlgorithmConstants;
import com.keyfactor.util.crypto.algorithm.AlgorithmTools;

/**
 * A CLI command for performing OCSP stress testing.
 * Sends multi-threaded OCSP requests to test OCSP responder performance.
 * NOTE: This command extends ErceCommandBase rather than ErceRestCommandBase, so it does not take the REST options
 * (--authkeystore, --hostname or the server TLS options), since OCSP stress testing can work against HTTP endpoints
 * without authentication.
 */
public class OcspStressTestCommand extends ErceCommandBase {

    private static final Logger log = Logger.getLogger(OcspStressTestCommand.class);

    private static final String OCSP_URL_ARG = "--ocspurl";
    private static final String OCSP_SN_FILE_ARG = "--ocspsnfile";
    private static final String CA_CERT_FILE_ARG = "--cacertfile";
    private static final String THREADS_ARG = "--threads";
    private static final String WAIT_TIME_ARG = "--waittime";
    private static final String REQ_TYPE_ARG = "--reqtype";
    private static final String NONCE_LEN_ARG = "--ocspnoncelen";
    private static final String DURATION_ARG = "--duration";
    private static final String RANDOM_WAIT_ARG = "--randomwait";
    private static final String VERIFY_NONCE_ARG = "--verifynonce";
    private static final String NO_VERIFY_ARG = "--noverify";
    private static final String OCSP_AUTH_STORE_ARG = "--ocspauthstore";
    private static final String OCSP_AUTH_PASSWD_ARG = "--ocspauthpasswd";
    private static final String SAVE_OCSP_ARG = "--saveocsp";
    private static final String OUTPUT_FORMAT_ARG = "--outputformat";
    private static final String OUTPUT_FILE_ARG = "--outputfile";
    private static final String PROGRESS_INTERVAL_ARG = "--progressinterval";
    private static final String CERT_ID_HASH_ARG = "--certidhash";
    private static final String DEFAULT_CERT_ID_HASH = "SHA256";

    /**
     * The hash algorithms for the CertID in a request, by the name given to --certidhash. The parameters are encoded
     * as OpenSSL encodes them: NULL for SHA-1 and SHA-2, absent for SHA-3.
     */
    private static final Map<String, AlgorithmIdentifier> CERT_ID_HASH_ALGORITHMS = new LinkedHashMap<>();
    static {
        CERT_ID_HASH_ALGORITHMS.put("SHA1", new AlgorithmIdentifier(OIWObjectIdentifiers.idSHA1, DERNull.INSTANCE));
        CERT_ID_HASH_ALGORITHMS.put("SHA224", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha224, DERNull.INSTANCE));
        CERT_ID_HASH_ALGORITHMS.put("SHA256", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE));
        CERT_ID_HASH_ALGORITHMS.put("SHA384", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384, DERNull.INSTANCE));
        CERT_ID_HASH_ALGORITHMS.put("SHA512", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512, DERNull.INSTANCE));
        CERT_ID_HASH_ALGORITHMS.put("SHA512-224", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512_224, DERNull.INSTANCE));
        CERT_ID_HASH_ALGORITHMS.put("SHA512-256", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512_256, DERNull.INSTANCE));
        CERT_ID_HASH_ALGORITHMS.put("SHA3-224", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha3_224));
        CERT_ID_HASH_ALGORITHMS.put("SHA3-256", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha3_256));
        CERT_ID_HASH_ALGORITHMS.put("SHA3-384", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha3_384));
        CERT_ID_HASH_ALGORITHMS.put("SHA3-512", new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha3_512));
    }

    /** At most this many responder certificates are remembered as checked, with their verifiers. */
    private static final int MAX_CHECKED_RESPONDERS = 100;

    /** Seconds the shutdown hook waits for workers to finish their current request. */
    private static final int SHUTDOWN_WAIT_SECONDS = 2;

    // Volatile flag to signal threads to stop
    private volatile boolean stopRequested = false;
    // Set once the results have been reported, by the test or by the shutdown hook
    private final AtomicBoolean finished = new AtomicBoolean();

    // Statistics of the current run, updated by all worker threads
    private final LongAdder totalSuccessfulRequests = new LongAdder();
    private final LongAdder goodCount = new LongAdder();
    private final LongAdder revokedCount = new LongAdder();
    private final LongAdder unknownCount = new LongAdder();
    private final LongAdder warmupRequests = new LongAdder();
    private int warmupSeconds;
    // Whether the requests are the same every time for a serial number, so that each is built once
    private boolean fixedRequests;
    private FailureTracker failures;
    private LatencyRecorder latency;
    // Responder certificates already checked, and whether the CA issued them for OCSP signing
    private final Map<X509CertificateHolder, Boolean> checkedResponders = new ConcurrentHashMap<>();
    // Verifiers for response signatures: of the CA, and of each responder certificate seen
    private ContentVerifierProvider caVerifier;
    private final Map<X509CertificateHolder, ContentVerifierProvider> responderVerifiers = new ConcurrentHashMap<>();

    {
        // Register OCSP-specific parameters
        registerParameter(new Parameter(OCSP_URL_ARG, "OCSP URL", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "OCSP responder URL, e.g. http://myhost:8080/ejbca/publicweb/status/ocsp"));
        registerParameter(new Parameter(OCSP_SN_FILE_ARG, "Serial number file", MandatoryMode.MANDATORY,
                StandaloneMode.FORBID, ParameterMode.ARGUMENT,
                "Certificate serial number file. Either simple list (one per line) or pipe-delimited format from --savecerts"));
        registerParameter(new Parameter(CA_CERT_FILE_ARG, "CA certificate file", MandatoryMode.MANDATORY,
                StandaloneMode.FORBID, ParameterMode.ARGUMENT, "PEM-encoded CA certificate file"));
        registerParameter(new Parameter(THREADS_ARG, "Number of threads", MandatoryMode.MANDATORY,
                StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Number of concurrent threads"));
        registerParameter(new Parameter(WAIT_TIME_ARG, "Wait time (ms)", MandatoryMode.MANDATORY,
                StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Milliseconds to wait between requests per thread"));
        registerParameter(new Parameter(REQ_TYPE_ARG, "Request type", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT,
                """
                        OCSP request method. Options:
                          POST (default) - Standard OCSP POST request with Content-Type: application/ocsp-request
                          GET - OCSP GET request with Base64-encoded request in URL path
                        Default: POST
                        Note: RFC 6960 Section A.1 recommends that GET requests longer than 255 bytes
                        after encoding SHOULD use POST instead. Signed OCSP requests are typically much
                        larger than unsigned requests and may exceed this limit."""));
        registerParameter(new Parameter(CERT_ID_HASH_ARG, "Hash algorithm", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "Hash algorithm for the issuer name and key hashes in the CertID of each request. One of "
                        + String.join(", ", CERT_ID_HASH_ALGORITHMS.keySet()) + ". Default: " + DEFAULT_CERT_ID_HASH
                        + ". The responder must accept the algorithm, and some reject SHA1."));
        registerParameter(new Parameter(NONCE_LEN_ARG, "Nonce length", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "Nonce length in bytes. Default: 32. Set to 0 to disable nonce"));
        registerParameter(new Parameter(DURATION_ARG, "Duration (seconds)", MandatoryMode.OPTIONAL,
                StandaloneMode.FORBID, ParameterMode.ARGUMENT,
                "Test duration in seconds. Default: run indefinitely until interrupted"));
        registerParameter(new Parameter(RANDOM_WAIT_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.FLAG, "Use random wait time between 0 and --waittime ms"));
        registerParameter(new Parameter(VERIFY_NONCE_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.FLAG, "Verify that OCSP response nonce matches request nonce. Only applicable when nonce is enabled"));
        registerParameter(new Parameter(NO_VERIFY_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.FLAG, "Do not verify the response signature or the responder certificate. Saves client "
                        + "CPU, so one client can send more requests, but responses from the wrong responder then count as successful"));
        registerParameter(new Parameter(OCSP_AUTH_STORE_ARG, "Keystore file", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "Keystore file (P12/JKS) containing private key and certificate for signing OCSP requests"));
        registerParameter(new Parameter(OCSP_AUTH_PASSWD_ARG, "Keystore password", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "Password for the OCSP request signing keystore"));
        registerParameter(new Parameter(SAVE_OCSP_ARG, "Directory path", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "Directory path to save OCSP requests and responses for debugging (e.g., ./ocsp-debug)"));
        registerParameter(new Parameter(OUTPUT_FORMAT_ARG, "Output format", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "Output format for test results. Options: 'console' (default), 'csv', 'markdown'. When csv or markdown is specified, --outputfile is required."));
        registerParameter(new Parameter(OUTPUT_FILE_ARG, "Output file", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "File path to save test results in CSV or Markdown format. Required when --outputformat is csv or markdown."));
        registerParameter(new Parameter(PROGRESS_INTERVAL_ARG, "Progress interval (seconds)", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, "Interval in seconds for displaying real-time progress updates. Default: 5 seconds. Set to 0 to disable progress updates."));
        registerParameter(new Parameter(StressSupport.NEW_CONNECTION_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.FLAG, StressSupport.NEW_CONNECTION_HELP));
        registerParameter(new Parameter(StressSupport.WARMUP_ARG, "seconds", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, StressSupport.WARMUP_HELP + " " + DURATION_ARG + " starts after the warm-up."));
        registerParameter(new Parameter(StressSupport.TIMEOUT_ARG, "seconds", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
                ParameterMode.ARGUMENT, StressSupport.TIMEOUT_HELP));
    }

    /** A certificate whose status is requested. */
    private static class CertificateInfo {
        private final String serialNumber;
        private final BigInteger serial;
        // The encoded request, when it is the same every time (no nonce and no signature), built on first use
        private volatile byte[] fixedRequest;

        CertificateInfo(String serialNumber, BigInteger serial) {
            this.serialNumber = serialNumber;
            this.serial = serial;
        }
    }

    /** The response to one OCSP request, and how long the HTTP exchange took. */
    private record OcspExchange(int statusCode, byte[] body, long elapsedNanos) {
    }

    /** An OCSP response that failed a check, with the category it is counted under. */
    private static class OcspCheckException extends Exception {
        @Serial
        private static final long serialVersionUID = 1L;
        private final String category;

        OcspCheckException(String category, String message) {
            super(message);
            this.category = category;
        }

        String getCategory() {
            return category;
        }
    }

    @Override
    protected CommandResult execute(ParameterContainer parameters) {
        final String ocspUrl = parameters.get(OCSP_URL_ARG);
        final String serialNumberFile = parameters.get(OCSP_SN_FILE_ARG);
        final String caCertFile = parameters.get(CA_CERT_FILE_ARG);
        final String reqType = (parameters.get(REQ_TYPE_ARG) != null ? parameters.get(REQ_TYPE_ARG) : "POST")
                .toUpperCase(Locale.ROOT);
        if (!reqType.equals("POST") && !reqType.equals("GET")) {
            log.error("Invalid " + REQ_TYPE_ARG + ": " + parameters.get(REQ_TYPE_ARG) + ". Must be POST or GET");
            return CommandResult.CLI_FAILURE;
        }

        final int numberOfThreads;
        try {
            numberOfThreads = Integer.parseInt(parameters.get(THREADS_ARG));
        } catch (NumberFormatException e) {
            log.error(THREADS_ARG + " was not a numeric value");
            return CommandResult.CLI_FAILURE;
        }
        if (numberOfThreads < 1) {
            log.error(THREADS_ARG + " must be a positive value");
            return CommandResult.CLI_FAILURE;
        }

        final int waitTime;
        try {
            waitTime = Integer.parseInt(parameters.get(WAIT_TIME_ARG));
        } catch (NumberFormatException e) {
            log.error(WAIT_TIME_ARG + " was not a numeric value");
            return CommandResult.CLI_FAILURE;
        }
        if (waitTime < 0) {
            log.error(WAIT_TIME_ARG + " must be non-negative");
            return CommandResult.CLI_FAILURE;
        }

        final String certIdHashName = parameters.get(CERT_ID_HASH_ARG) != null ? parameters.get(CERT_ID_HASH_ARG)
                : DEFAULT_CERT_ID_HASH;
        final AlgorithmIdentifier certIdHash = CERT_ID_HASH_ALGORITHMS.get(certIdHashName.toUpperCase(Locale.ROOT));
        if (certIdHash == null) {
            log.error("Unknown " + CERT_ID_HASH_ARG + " " + certIdHashName + ". Must be one of "
                    + String.join(", ", CERT_ID_HASH_ALGORITHMS.keySet()));
            return CommandResult.CLI_FAILURE;
        }

        final int nonceLength;
        if (parameters.get(NONCE_LEN_ARG) != null) {
            try {
                nonceLength = Integer.parseInt(parameters.get(NONCE_LEN_ARG));
            } catch (NumberFormatException e) {
                log.error(NONCE_LEN_ARG + " was not a numeric value");
                return CommandResult.CLI_FAILURE;
            }
        } else {
            nonceLength = 32;
        }

        final boolean verifyNonce = parameters.containsKey(VERIFY_NONCE_ARG);
        final boolean verifySignature = !parameters.containsKey(NO_VERIFY_ARG);

        final long duration;
        if (parameters.get(DURATION_ARG) != null) {
            try {
                duration = Long.parseLong(parameters.get(DURATION_ARG)) * 1000L; // Convert to ms
            } catch (NumberFormatException e) {
                log.error(DURATION_ARG + " was not a numeric value");
                return CommandResult.CLI_FAILURE;
            }
        } else {
            duration = Long.MAX_VALUE; // Run indefinitely
        }

        final boolean randomWait = parameters.containsKey(RANDOM_WAIT_ARG);

        // Parse OCSP request signing parameters
        final String ocspAuthStore = parameters.get(OCSP_AUTH_STORE_ARG);
        final String ocspAuthPasswd = parameters.get(OCSP_AUTH_PASSWD_ARG);

        // Validate: if one is provided, both must be provided
        if ((ocspAuthStore != null && ocspAuthPasswd == null) || (ocspAuthStore == null && ocspAuthPasswd != null)) {
            log.error("Both " + OCSP_AUTH_STORE_ARG + " and " + OCSP_AUTH_PASSWD_ARG + " must be specified together for request signing");
            return CommandResult.CLI_FAILURE;
        }

        // Parse save OCSP debug files parameter
        final String saveOcspDir = parameters.get(SAVE_OCSP_ARG);
        if (saveOcspDir != null) {
            File dir = new File(saveOcspDir);
            if (!dir.exists()) {
                if (!dir.mkdirs()) {
                    log.error("Failed to create directory: " + saveOcspDir);
                    return CommandResult.CLI_FAILURE;
                }
                log.info("Created directory for OCSP debug files: " + saveOcspDir);
            } else if (!dir.isDirectory()) {
                log.error("Path exists but is not a directory: " + saveOcspDir);
                return CommandResult.CLI_FAILURE;
            }
        }

        // Parse output format parameters
        final String outputFormat = parameters.get(OUTPUT_FORMAT_ARG) != null ? parameters.get(OUTPUT_FORMAT_ARG) : "console";
        final String outputFile = parameters.get(OUTPUT_FILE_ARG);

        // Validate output format
        if (!outputFormat.equals("console") && !outputFormat.equals("csv") && !outputFormat.equals("markdown")) {
            log.error("Invalid output format: " + outputFormat + ". Must be 'console', 'csv', or 'markdown'");
            return CommandResult.CLI_FAILURE;
        }

        // Validate that outputFile is provided if format is csv or markdown
        if ((outputFormat.equals("csv") || outputFormat.equals("markdown")) && outputFile == null) {
            log.error("--outputfile is required when --outputformat is '" + outputFormat + "'");
            return CommandResult.CLI_FAILURE;
        }

        // Parse progress interval
        final int progressInterval;
        if (parameters.get(PROGRESS_INTERVAL_ARG) != null) {
            try {
                progressInterval = Integer.parseInt(parameters.get(PROGRESS_INTERVAL_ARG));
            } catch (NumberFormatException e) {
                log.error(PROGRESS_INTERVAL_ARG + " was not a numeric value");
                return CommandResult.CLI_FAILURE;
            }
            if (progressInterval < 0) {
                log.error(PROGRESS_INTERVAL_ARG + " must be non-negative");
                return CommandResult.CLI_FAILURE;
            }
        } else {
            progressInterval = 5; // Default: 5 seconds
        }

        final boolean newConnection = parameters.containsKey(StressSupport.NEW_CONNECTION_ARG);
        final int timeoutSeconds = StressSupport.parseTimeout(parameters.get(StressSupport.TIMEOUT_ARG));
        if (timeoutSeconds < 0) {
            log.error(StressSupport.TIMEOUT_ARG + " must be a positive number of seconds");
            return CommandResult.CLI_FAILURE;
        }
        final int warmupSeconds = StressSupport.parseWarmup(parameters.get(StressSupport.WARMUP_ARG));
        if (warmupSeconds < 0) {
            log.error(StressSupport.WARMUP_ARG + " must be a number of seconds, 0 or more");
            return CommandResult.CLI_FAILURE;
        }

        // Load certificate serial numbers
        List<CertificateInfo> certList = loadCertificateInfo(serialNumberFile);
        if (certList == null || certList.isEmpty()) {
            log.error("No certificate serial numbers loaded from file: " + serialNumberFile);
            return CommandResult.CLI_FAILURE;
        }
        log.info("Loaded " + certList.size() + " certificate serial numbers");

        // Load CA certificate
        X509Certificate caCert = loadCaCertificate(caCertFile);
        if (caCert == null) {
            log.error("Failed to load CA certificate from file: " + caCertFile);
            return CommandResult.CLI_FAILURE;
        }
        log.info("Loaded CA certificate: " + caCert.getSubjectX500Principal().getName());
        final X509CertificateHolder caCertHolder;
        try {
            caCertHolder = new X509CertificateHolder(caCert.getEncoded());
        } catch (CertificateEncodingException | IOException e) {
            log.error("Failed to encode the CA certificate: " + e.getMessage());
            return CommandResult.CLI_FAILURE;
        }

        // Load signing credentials if provided
        final PrivateKey signingKey;
        final X509Certificate[] signingCertChain;
        final String signatureAlgorithm;
        if (ocspAuthStore != null) {
            try {
                Object[] credentials = loadSigningCredentials(ocspAuthStore, ocspAuthPasswd);
                signingKey = (PrivateKey) credentials[0];
                signingCertChain = (X509Certificate[]) credentials[1];
                signatureAlgorithm = getSignatureAlgorithm(signingCertChain[0].getPublicKey());
                // Fails now, rather than in every request, if the key cannot sign with the algorithm
                new JcaContentSignerBuilder(signatureAlgorithm).setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(signingKey);
                log.info("Loaded OCSP request signing credentials from: " + ocspAuthStore);
                log.info("Signing certificate: " + signingCertChain[0].getSubjectX500Principal().getName());
                log.info("Request signature algorithm: " + signatureAlgorithm);
            } catch (Exception e) {
                log.error("Failed to load signing credentials: " + e.getMessage());
                return CommandResult.CLI_FAILURE;
            }
        } else {
            signingKey = null;
            signingCertChain = null;
            signatureAlgorithm = null;
        }

        // Start the stress test
        log.info("Starting OCSP stress test with " + numberOfThreads + " threads");
        log.info("OCSP URL: " + ocspUrl);
        log.info("Request type: " + reqType);
        log.info("CertID hash algorithm: " + certIdHashName.toUpperCase(Locale.ROOT));
        log.info("Wait time: " + waitTime + " ms" + (randomWait ? " (random)" : ""));
        log.info("Duration: " + (duration == Long.MAX_VALUE ? "unlimited" : (duration / 1000) + " seconds"));
        if (warmupSeconds > 0) {
            log.info("Warm-up: " + seconds(warmupSeconds) + ", whose requests are not counted");
        }

        if (!verifySignature) {
            log.info("Response signatures are not verified");
        }

        // Everything that is the same for every request is prepared now, so that workers spend little time per request
        final List<OcspRequestFactory.Builder> builders = new ArrayList<>();
        try {
            final OcspRequestFactory requestFactory = new OcspRequestFactory(caCertHolder, certIdHash, nonceLength,
                    signingKey, signingCertChain, signatureAlgorithm);
            for (int i = 0; i < numberOfThreads; i++) {
                builders.add(requestFactory.newBuilder());
            }
            fixedRequests = requestFactory.isFixed();
            if (fixedRequests) {
                log.info("Requests have no nonce and are not signed, so each is built once per serial number");
            }
            caVerifier = new JcaContentVerifierProviderBuilder().setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(caCertHolder);
        } catch (Exception e) {
            log.error("Failed to prepare the OCSP requests: " + e.getMessage());
            return CommandResult.CLI_FAILURE;
        }

        final long durationNanos = duration == Long.MAX_VALUE ? Long.MAX_VALUE : TimeUnit.MILLISECONDS.toNanos(duration);
        resetStatistics();
        this.warmupSeconds = warmupSeconds;

        final ExecutorService workers = StressSupport.newWorkerPool(numberOfThreads, "erce-ocspstress");
        final CloseableHttpClient httpClient = StressSupport.newHttpClient(null, null, numberOfThreads, newConnection,
                timeoutSeconds);
        // Requests are counted, and --duration runs, from the end of the warm-up
        final long startNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(warmupSeconds);
        final Thread progressThread = startProgressThread(progressInterval, startNanos);

        // On Ctrl+C, stop the workers and report what was measured until then
        Thread shutdownHook = new Thread(() -> {
            System.out.println();
            System.out.println("Shutdown signal received, stopping test and calculating statistics...");
            stopRequested = true;
            workers.shutdownNow();
            try {
                workers.awaitTermination(SHUTDOWN_WAIT_SECONDS, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
            }
            finishRun(System.nanoTime() - startNanos, outputFormat, outputFile, System.out::println);
        }, "erce-ocspstress-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);

        // Launch threads
        final List<CompletableFuture<Void>> futures = new ArrayList<>();
        for (int threadNumber = 0; threadNumber < numberOfThreads; threadNumber++) {
            final int threadId = threadNumber;

            final OcspRequestFactory.Builder builder = builders.get(threadNumber);

            futures.add(CompletableFuture.runAsync(() -> {
                int requestCount = 0;

                while (shouldContinue(startNanos, durationNanos)) {
                    // Randomly select a certificate
                    CertificateInfo cert = certList.get(ThreadLocalRandom.current().nextInt(certList.size()));

                    // A request completed during the warm-up is not counted
                    boolean answered = false;
                    boolean counted = false;
                    try {
                        final OcspRequestFactory.Request request = fixedRequests ? fixedRequest(cert, builder)
                                : builder.build(cert.serial);

                        // Save debug request if enabled
                        saveDebugRequest(request.encoded(), saveOcspDir, threadId, requestCount);

                        // Send request; only the HTTP exchange is timed
                        final OcspExchange exchange = sendOcspRequest(httpClient, request.encoded(), ocspUrl, reqType);
                        answered = true;
                        counted = countCompleted(startNanos);
                        String status = parseOcspResponse(exchange, caCertHolder, request.nonce(), verifyNonce,
                                verifySignature, saveOcspDir, threadId, requestCount);
                        if (counted) {
                            latency.recordNanos(exchange.elapsedNanos());
                            countStatus(status);
                            totalSuccessfulRequests.increment();
                        }
                    } catch (OcspCheckException e) {
                        if (counted) {
                            failures.record(e.getCategory(), failureMessage(threadId, cert, e));
                        }
                    } catch (Exception e) {
                        if (!answered) {
                            counted = countCompleted(startNanos);
                        }
                        // A request cut short by stopping the test is not a failure
                        if (counted && !stopRequested) {
                            failures.record((e instanceof IOException ? "Request error: " : "")
                                    + e.getClass().getSimpleName(), failureMessage(threadId, cert, e));
                        }
                    }

                    requestCount++;

                    // Wait between requests
                    if (waitTime > 0) {
                        try {
                            int actualWait = randomWait ? ThreadLocalRandom.current().nextInt(waitTime + 1) : waitTime;
                            Thread.sleep(actualWait);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                }

                log.info("Thread " + threadId + " completed " + requestCount + " requests");
            }, workers));
        }

        // Wait for all threads to complete
        try {
            CompletableFuture.allOf(futures.toArray(new CompletableFuture<?>[0])).get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.info("\nTest interrupted, stopping threads...");
        } catch (ExecutionException e) {
            log.error("Thread execution error: " + e.getMessage());
        }
        final long elapsedNanos = System.nanoTime() - startNanos;
        stopRequested = true;
        workers.shutdownNow();
        stopProgressThread(progressThread);

        // Remove shutdown hook since we completed normally
        try {
            Runtime.getRuntime().removeShutdownHook(shutdownHook);
        } catch (IllegalStateException e) {
            // Shutdown already in progress, hook will handle statistics
            return CommandResult.SUCCESS;
        }
        try {
            httpClient.close();
        } catch (IOException e) {
            log.debug("Failed to close the HTTP client: " + e.getMessage());
        }

        if (!finishRun(elapsedNanos, outputFormat, outputFile, log::info)) {
            return CommandResult.CLI_FAILURE;
        }

        // Some failures are expected in a stress test, but a run where no request succeeded has failed
        if (totalSuccessfulRequests.sum() == 0) {
            log.error("No OCSP request succeeded.");
            return CommandResult.FUNCTIONAL_FAILURE;
        }
        return CommandResult.SUCCESS;
    }

    private void resetStatistics() {
        stopRequested = false;
        finished.set(false);
        totalSuccessfulRequests.reset();
        goodCount.reset();
        revokedCount.reset();
        unknownCount.reset();
        warmupRequests.reset();
        failures = new FailureTracker(log);
        latency = new LatencyRecorder();
        checkedResponders.clear();
        responderVerifiers.clear();
    }

    /**
     * @param measureStartNanos when the warm-up ends, as a value of {@link System#nanoTime()}
     * @return true if a request completed now is counted, false if it completed during the warm-up, when it is
     *         counted as a warm-up request
     */
    private boolean countCompleted(final long measureStartNanos) {
        if (System.nanoTime() - measureStartNanos >= 0) {
            return true;
        }
        warmupRequests.increment();
        return false;
    }

    /** @return the request for a certificate when requests are the same every time, built on first use */
    private static OcspRequestFactory.Request fixedRequest(final CertificateInfo cert,
            final OcspRequestFactory.Builder builder) throws OCSPException, IOException {
        byte[] encoded = cert.fixedRequest;
        if (encoded == null) {
            encoded = builder.build(cert.serial).encoded();
            cert.fixedRequest = encoded;
        }
        return new OcspRequestFactory.Request(encoded, null);
    }

    private void countStatus(final String status) {
        switch (status) {
        case "GOOD" -> goodCount.increment();
        case "REVOKED" -> revokedCount.increment();
        default -> unknownCount.increment();
        }
    }

    private static String failureMessage(final int threadId, final CertificateInfo cert, final Exception e) {
        return "Thread " + threadId + " - OCSP request failed for SN " + cert.serialNumber + ": " + e.getMessage();
    }

    /** @return the number of completed requests, successful or not */
    private long getCompletedRequests() {
        return totalSuccessfulRequests.sum() + failures.getTotal();
    }

    /**
     * Starts a daemon thread that prints the progress every interval, or returns null if the interval is 0.
     *
     * @param measureStartNanos when the warm-up ends, as a value of {@link System#nanoTime()}
     */
    private Thread startProgressThread(final int progressInterval, final long measureStartNanos) {
        if (progressInterval <= 0) {
            return null;
        }
        final Thread progressThread = new Thread(() -> {
            long lastCompleted = 0;
            long lastTime = System.nanoTime();

            while (!stopRequested) {
                try {
                    Thread.sleep(progressInterval * 1000L);
                } catch (InterruptedException e) {
                    break;
                }
                if (stopRequested) {
                    break;
                }

                long currentTime = System.nanoTime();
                if (currentTime - measureStartNanos < 0) {
                    System.out.printf("Progress: warming up, %d requests completed%n", warmupRequests.sum());
                    continue;
                }
                long currentCompleted = getCompletedRequests();
                // The first interval after the warm-up starts when the warm-up ends
                final long intervalStart = lastTime - measureStartNanos < 0 ? measureStartNanos : lastTime;
                double intervalSeconds = (currentTime - intervalStart) / 1e9;
                double requestsPerSec = intervalSeconds > 0 ? (currentCompleted - lastCompleted) / intervalSeconds : 0;

                System.out.printf("Progress: %d requests (%d successful, %d failed) - %.2f req/s%n",
                        currentCompleted, totalSuccessfulRequests.sum(), failures.getTotal(), requestsPerSec);

                lastCompleted = currentCompleted;
                lastTime = currentTime;
            }
        }, "erce-ocspstress-progress");
        progressThread.setDaemon(true);
        progressThread.start();
        return progressThread;
    }

    private static void stopProgressThread(final Thread progressThread) {
        if (progressThread != null) {
            progressThread.interrupt();
        }
    }

    /**
     * Reports the statistics and writes the results file, once: either when the test ends or from the shutdown hook.
     *
     * @param elapsedNanos the time since the end of the warm-up; negative if the test ended during it
     * @param out where the report goes
     * @return false if the results file could not be written
     */
    private boolean finishRun(final long elapsedNanos, final String outputFormat, final String outputFile,
            final Consumer<String> out) {
        if (!finished.compareAndSet(false, true)) {
            return true;
        }
        final long durationMillis = TimeUnit.NANOSECONDS.toMillis(Math.max(0, elapsedNanos));
        final LatencyRecorder.Summary summary = latency.summarize();
        reportStatistics(durationMillis, elapsedNanos < 0, summary, out);
        try {
            if (outputFormat.equals("csv")) {
                writeResultsToCsv(outputFile, durationMillis, summary);
            } else if (outputFormat.equals("markdown")) {
                writeResultsToMarkdown(outputFile, durationMillis, summary);
            } else {
                return true;
            }
            out.accept("Results saved to " + outputFile);
            return true;
        } catch (IOException e) {
            out.accept("Failed to write " + outputFormat + " results to file: " + e.getMessage());
            return false;
        }
    }

    private static String seconds(final int seconds) {
        return seconds + (seconds == 1 ? " second" : " seconds");
    }

    /**
     * Check if the test should continue based on duration
     */
    private boolean shouldContinue(long startNanos, long durationNanos) {
        return !stopRequested && (System.nanoTime() - startNanos) < durationNanos;
    }

    /**
     * Load certificate serial numbers from file
     * Supports two formats:
     * 1. Simple list: one serial number per line (decimal or hex with 0x prefix)
     * 2. Pipe-delimited: serialNumber|issuerDn (from --savecerts)
     */
    private List<CertificateInfo> loadCertificateInfo(String filename) {
        List<CertificateInfo> certs = new ArrayList<>();
        int lineNumber = 0;
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }

                try {
                    // Try pipe-delimited format first
                    if (line.contains("|")) {
                        String[] parts = line.split("\\|", 2);
                        certs.add(new CertificateInfo(parts[0], new BigInteger(parts[0].trim(), 16)));
                    } else {
                        // Simple serial number format
                        BigInteger serialNumber;
                        if (line.startsWith("0x") || line.startsWith("0X")) {
                            serialNumber = new BigInteger(line.substring(2), 16);
                        } else {
                            try {
                                serialNumber = new BigInteger(line, 16);
                            } catch (NumberFormatException e) {
                                // Try decimal format
                                serialNumber = new BigInteger(line);
                            }
                        }
                        certs.add(new CertificateInfo(serialNumber.toString(16).toUpperCase(Locale.ROOT), serialNumber));
                    }
                } catch (NumberFormatException e) {
                    log.warn("Skipping invalid serial number at line " + lineNumber + ": " + line);
                }
            }
        } catch (IOException e) {
            log.error("Failed to load certificate info: " + e.getMessage());
            return null;
        }
        return certs;
    }

    /**
     * Load CA certificate from PEM file
     */
    private X509Certificate loadCaCertificate(String filename) {
        try {
            List<X509Certificate> certs = CertTools.getCertsFromPEM(filename, X509Certificate.class);
            if (certs.isEmpty()) {
                log.error("No certificates found in CA certificate file");
                return null;
            }
            return certs.get(0);
        } catch (CertificateParsingException e) {
            log.error("Failed to parse CA certificate: " + e.getMessage());
            return null;
        } catch (Exception e) {
            log.error("Failed to load CA certificate: " + e.getMessage());
            return null;
        }
    }

    /**
     * Load signing credentials from keystore (P12 or JKS)
     * Returns array: [0] = PrivateKey, [1] = X509Certificate[]
     */
    private Object[] loadSigningCredentials(String keystorePath, String password) throws Exception {
        FileInputStream fis = null;
        try {
            fis = new FileInputStream(keystorePath);

            // Try PKCS12 first
            KeyStore keystore;
            try {
                keystore = KeyStore.getInstance("PKCS12");
                keystore.load(fis, password.toCharArray());
            } catch (Exception e) {
                // If PKCS12 fails, try JKS
                fis.close();
                fis = new FileInputStream(keystorePath);
                keystore = KeyStore.getInstance("JKS");
                keystore.load(fis, password.toCharArray());
            }

            // Find the first private key entry
            Enumeration<String> aliases = keystore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (keystore.isKeyEntry(alias)) {
                    PrivateKey privateKey = (PrivateKey) keystore.getKey(alias, password.toCharArray());
                    Certificate[] certChain = keystore.getCertificateChain(alias);

                    if (privateKey != null && certChain != null && certChain.length > 0) {
                        // Convert to X509Certificate array
                        X509Certificate[] x509Chain = new X509Certificate[certChain.length];
                        for (int i = 0; i < certChain.length; i++) {
                            x509Chain[i] = (X509Certificate) certChain[i];
                        }
                        return new Object[] { privateKey, x509Chain };
                    }
                }
            }

            throw new Exception("No private key entry found in keystore");
        } finally {
            if (fis != null) {
                try {
                    fis.close();
                } catch (Exception ignored) {
                }
            }
        }
    }

    /**
     * Sends an OCSP request and reads the response.
     */
    private OcspExchange sendOcspRequest(CloseableHttpClient httpClient, byte[] requestBytes, String ocspUrl, String reqType) throws IOException {
        final HttpRequestBase request;
        switch (reqType) {
        case "POST":
            HttpPost postRequest = new HttpPost(ocspUrl);
            postRequest.setHeader("Content-Type", "application/ocsp-request");
            postRequest.setEntity(new ByteArrayEntity(requestBytes));
            request = postRequest;
            break;

        case "GET":
            // Encode OCSP request as Base64 per RFC 6960 Section A.1.1
            byte[] base64Bytes = Base64.encode(requestBytes);
            String base64Req = new String(base64Bytes, StandardCharsets.US_ASCII);

            // EJBCA's OCSP servlet expects standard Base64 with URL encoding
            // It uses URLDecoder.decode() then replaces spaces with '+' before Base64 decoding
            // So we need to percent-encode the Base64 special characters
            String urlEncodedBase64 = base64Req
                .replace("+", "%2B")  // Percent-encode plus signs
                .replace("/", "%2F")  // Percent-encode slashes
                .replace("=", "%3D"); // Percent-encode padding

            request = new HttpGet(ocspUrl + "/" + urlEncodedBase64);
            break;

        default:
            throw new IllegalArgumentException("Unknown request type: " + reqType);
        }

        final long start = System.nanoTime();
        try (CloseableHttpResponse response = httpClient.execute(request)) {
            final HttpEntity entity = response.getEntity();
            // Reading the whole body also lets the connection be reused
            final byte[] body = entity == null ? new byte[0] : EntityUtils.toByteArray(entity);
            return new OcspExchange(response.getStatusLine().getStatusCode(), body, System.nanoTime() - start);
        }
    }

    /**
     * Parse OCSP response, verify signature, and extract certificate status
     */
    private String parseOcspResponse(OcspExchange exchange, X509CertificateHolder caCert, byte[] requestNonce, boolean verifyNonce, boolean verifySignature, String saveOcspDir, int threadId, int requestNum) throws Exception {
        int statusCode = exchange.statusCode();

        if (statusCode != 200) {
            throw new OcspCheckException("HTTP " + statusCode, "HTTP error: " + statusCode);
        }

        byte[] responseBytes = exchange.body();

        // Save debug response if enabled
        saveDebugResponse(responseBytes, saveOcspDir, threadId, requestNum);

        OCSPResp ocspResp;
        try {
            ocspResp = new OCSPResp(responseBytes);
        } catch (IOException e) {
            throw new OcspCheckException("Unparsable OCSP response", "Unparsable OCSP response: " + e.getMessage());
        }

        if (ocspResp.getStatus() != OCSPResp.SUCCESSFUL) {
            throw new OcspCheckException("OCSP response status " + ocspResp.getStatus(),
                    "OCSP response status: " + ocspResp.getStatus());
        }

        BasicOCSPResp basicResp = (BasicOCSPResp) ocspResp.getResponseObject();

        if (verifySignature) {
            verifyOcspResponseSignature(basicResp, caCert);
        }

        // Verify nonce if requested
        if (verifyNonce && requestNonce != null) {
            if (!verifyResponseNonce(basicResp, requestNonce)) {
                throw new OcspCheckException("Nonce mismatch", "OCSP response nonce verification failed");
            }
        }

        SingleResp[] responses = basicResp.getResponses();

        if (responses.length == 0) {
            throw new OcspCheckException("No responses", "No responses in OCSP reply");
        }

        Object certStatus = responses[0].getCertStatus();

        if (certStatus == null) {
            return "GOOD";
        } else if (certStatus instanceof RevokedStatus) {
            return "REVOKED";
        } else if (certStatus instanceof UnknownStatus) {
            return "UNKNOWN";
        }

        return "UNKNOWN";
    }

    /**
     * Returns the algorithm for signing requests with a key: SHA-256 for RSA, which would otherwise get SHA-1, and the
     * first algorithm that suits the key otherwise, such as SHA384withECDSA for a P-384 key or ML-DSA-65.
     */
    private static String getSignatureAlgorithm(final PublicKey publicKey) {
        if (publicKey instanceof RSAPublicKey) {
            return AlgorithmConstants.SIGALG_SHA256_WITH_RSA;
        }
        final List<String> algorithms = AlgorithmTools.getSignatureAlgorithms(publicKey);
        if (algorithms.isEmpty()) {
            throw new IllegalArgumentException("No signature algorithm is known for " + publicKey.getAlgorithm() + " keys");
        }
        return algorithms.get(0);
    }

    /**
     * Checks that the response is signed by the CA, or by a responder certificate that the CA issued for OCSP signing
     * (RFC 6960, section 4.2.2.2).
     */
    private void verifyOcspResponseSignature(BasicOCSPResp basicResp, X509CertificateHolder caCert) throws OcspCheckException {
        final X509CertificateHolder[] certs = basicResp.getCerts();
        // A responder that signs with the CA key may still include the CA certificate
        final X509CertificateHolder signer = certs != null && certs.length > 0 && !certs[0].equals(caCert) ? certs[0] : caCert;
        if (signer != caCert) {
            checkResponderCertificate(signer, caCert);
        }
        try {
            final ContentVerifierProvider verifierProvider = signer == caCert ? caVerifier : getResponderVerifier(signer);
            if (!basicResp.isSignatureValid(verifierProvider)) {
                throw new OcspCheckException("Invalid signature", "OCSP response signature verification failed");
            }
        } catch (OperatorCreationException | CertificateException | OCSPException e) {
            throw new OcspCheckException("Invalid signature", "OCSP response signature could not be verified: " + e.getMessage());
        }
    }

    /** @return a verifier for the signatures of a responder certificate, built once per certificate */
    private ContentVerifierProvider getResponderVerifier(X509CertificateHolder responderCert)
            throws OperatorCreationException, CertificateException {
        ContentVerifierProvider verifier = responderVerifiers.get(responderCert);
        if (verifier == null) {
            verifier = new JcaContentVerifierProviderBuilder().setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(responderCert);
            if (responderVerifiers.size() < MAX_CHECKED_RESPONDERS) {
                responderVerifiers.put(responderCert, verifier);
            }
        }
        return verifier;
    }

    /** Checks that a responder certificate is valid now, and that the CA issued it for OCSP signing. */
    private void checkResponderCertificate(X509CertificateHolder responderCert, X509CertificateHolder caCert) throws OcspCheckException {
        if (!responderCert.isValidOn(new Date())) {
            throw new OcspCheckException("Untrusted responder certificate", "The OCSP responder certificate "
                    + responderCert.getSubject() + " is not valid now");
        }
        // Checked once per certificate: verifying the CA signature for every response would load the client
        Boolean issuedForOcspSigning = checkedResponders.get(responderCert);
        if (issuedForOcspSigning == null) {
            issuedForOcspSigning = isIssuedForOcspSigning(responderCert, caCert);
            if (checkedResponders.size() < MAX_CHECKED_RESPONDERS) {
                checkedResponders.put(responderCert, issuedForOcspSigning);
            }
        }
        if (!issuedForOcspSigning) {
            throw new OcspCheckException("Untrusted responder certificate", "The OCSP responder certificate "
                    + responderCert.getSubject() + " was not issued by " + caCert.getSubject() + " for OCSP signing");
        }
    }

    private static boolean isIssuedForOcspSigning(X509CertificateHolder responderCert, X509CertificateHolder caCert) {
        if (!responderCert.getIssuer().equals(caCert.getSubject())) {
            return false;
        }
        final ExtendedKeyUsage extendedKeyUsage = responderCert.getExtensions() == null ? null
                : ExtendedKeyUsage.fromExtensions(responderCert.getExtensions());
        if (extendedKeyUsage == null || !extendedKeyUsage.hasKeyPurposeId(KeyPurposeId.id_kp_OCSPSigning)) {
            return false;
        }
        try {
            return responderCert.isSignatureValid(new JcaContentVerifierProviderBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME).build(caCert));
        } catch (OperatorCreationException | CertificateException | CertException e) {
            return false;
        }
    }

    /**
     * Verify that OCSP response nonce matches the request nonce
     */
    private boolean verifyResponseNonce(BasicOCSPResp basicResp, byte[] requestNonce) {
        try {
            // Get the nonce extension from the response
            Extension nonceExt = basicResp.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);

            if (nonceExt == null) {
                log.error("OCSP response does not contain a nonce extension");
                return false;
            }

            // Extract the nonce value from the extension
            // The extension value is already a DEROctetString, and getExtnValue() returns its content
            // which is another DER-encoded octet string containing the actual nonce
            byte[] extnValueBytes = nonceExt.getExtnValue().getOctets();

            // Parse the inner DEROctetString to get the actual nonce bytes
            DEROctetString derNonce = (DEROctetString) DEROctetString.fromByteArray(extnValueBytes);
            byte[] actualNonce = derNonce.getOctets();

            // Compare the nonces
            if (requestNonce.length != actualNonce.length) {
                log.error("OCSP nonce length mismatch: request=" + requestNonce.length + ", response=" + actualNonce.length);
                return false;
            }

            for (int i = 0; i < requestNonce.length; i++) {
                if (requestNonce[i] != actualNonce[i]) {
                    log.error("OCSP nonce mismatch at position " + i);
                    return false;
                }
            }

            return true;
        } catch (Exception e) {
            log.error("OCSP nonce verification error: " + e.getMessage());
            return false;
        }
    }

    /**
     * Save OCSP request to file for debugging
     */
    private void saveDebugRequest(byte[] request, String saveDir, int threadId, int requestNum) {
        if (saveDir == null) {
            return;
        }

        try {
            String filename = String.format("ocsp-req-t%d-r%d.der", threadId, requestNum);
            File debugFile = new File(saveDir, filename);
            Files.write(debugFile.toPath(), request);
        } catch (Exception e) {
            // Silently ignore debug save failures
            log.debug("Failed to save OCSP request: " + e.getMessage());
        }
    }

    /**
     * Save OCSP response to file for debugging
     */
    private void saveDebugResponse(byte[] responseBytes, String saveDir, int threadId, int requestNum) {
        if (saveDir == null) {
            return;
        }

        try {
            String filename = String.format("ocsp-resp-t%d-r%d.der", threadId, requestNum);
            File debugFile = new File(saveDir, filename);
            Files.write(debugFile.toPath(), responseBytes);
        } catch (Exception e) {
            // Silently ignore debug save failures
            log.debug("Failed to save OCSP response: " + e.getMessage());
        }
    }

    /**
     * Report aggregated statistics from all threads
     *
     * @param out where each line goes: the logger, or System.out in the shutdown hook, where logging may already
     *            have stopped
     */
    private void reportStatistics(long duration, boolean endedDuringWarmup, LatencyRecorder.Summary summary,
            Consumer<String> out) {
        long successfulRequests = totalSuccessfulRequests.sum();
        long totalFailures = failures.getTotal();
        long totalRequests = successfulRequests + totalFailures;
        double executionTime = duration / 1000.0;

        out.accept("");
        out.accept("===== OCSP Stress Test Results =====");
        out.accept("Total execution time: " + String.format("%.2f", executionTime) + " seconds"
                + (warmupSeconds > 0 ? ", after a warm-up of " + seconds(warmupSeconds) : ""));
        if (warmupSeconds > 0) {
            out.accept("Requests completed during the warm-up, not counted: " + warmupRequests.sum());
            if (endedDuringWarmup) {
                out.accept("The test ended during the warm-up, so nothing was measured.");
            }
        }
        out.accept("Total requests: " + totalRequests);
        out.accept("Successful requests: " + successfulRequests);
        out.accept("Failed requests: " + totalFailures);
        if (executionTime > 0) {
            out.accept("Throughput: " + String.format("%.2f", totalRequests / executionTime) + " requests/second");
        }

        // Response time statistics
        if (summary.count() > 0) {
            out.accept("");
            out.accept("Response Times of successful requests (ms):");
            summary.toReportLines().forEach(out);
        }

        // Certificate status breakdown
        if (successfulRequests > 0) {
            out.accept("");
            out.accept("Certificate Status Distribution:");
            out.accept("  GOOD: " + goodCount.sum());
            out.accept("  REVOKED: " + revokedCount.sum());
            out.accept("  UNKNOWN: " + unknownCount.sum());
        }

        failures.report("Failures by kind", out);
    }

    /**
     * Write test results to CSV file
     */
    private void writeResultsToCsv(String filename, long duration, LatencyRecorder.Summary summary) throws IOException {
        long successfulRequests = totalSuccessfulRequests.sum();
        long totalFailures = failures.getTotal();
        long totalRequests = successfulRequests + totalFailures;
        double executionTime = duration / 1000.0;
        double throughput = executionTime > 0 ? totalRequests / executionTime : 0;

        try (PrintWriter writer = new PrintWriter(new BufferedWriter(new FileWriter(filename)))) {
            // Write header
            writer.println("Test Duration (s),Total Requests,Successful,Failed,Throughput (req/s),Min Response (ms),Max Response (ms),Avg Response (ms),P50 (ms),P95 (ms),P99 (ms),GOOD,REVOKED,UNKNOWN,Timestamp");

            // Write data row
            String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
            writer.println(String.format(Locale.ROOT, "%.2f,%d,%d,%d,%.2f,%s,%s,%s,%s,%s,%s,%d,%d,%d,%s",
                    executionTime, totalRequests, successfulRequests, totalFailures, throughput,
                    LatencyRecorder.Summary.format(summary.min()), LatencyRecorder.Summary.format(summary.max()),
                    LatencyRecorder.Summary.format(summary.mean()), LatencyRecorder.Summary.format(summary.p50()),
                    LatencyRecorder.Summary.format(summary.p95()), LatencyRecorder.Summary.format(summary.p99()),
                    goodCount.sum(), revokedCount.sum(), unknownCount.sum(), timestamp));
        }
    }

    /**
     * Write test results to Markdown file
     */
    private void writeResultsToMarkdown(String filename, long duration, LatencyRecorder.Summary summary) throws IOException {
        long successfulRequests = totalSuccessfulRequests.sum();
        long totalFailures = failures.getTotal();
        long totalRequests = successfulRequests + totalFailures;
        double executionTime = duration / 1000.0;
        double throughput = executionTime > 0 ? totalRequests / executionTime : 0;

        String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());

        try (PrintWriter writer = new PrintWriter(new BufferedWriter(new FileWriter(filename)))) {
            writer.println("# OCSP Stress Test Results");
            writer.println();
            writer.println("**Generated:** " + timestamp);
            writer.println();

            // Test Configuration section
            writer.println("## Test Configuration");
            writer.println();
            writer.println("| Metric | Value |");
            writer.println("|--------|-------|");
            writer.println(String.format("| Test Duration | %.2f seconds |", executionTime));
            writer.println();

            // Performance Metrics table
            writer.println("## Performance Metrics");
            writer.println();
            writer.println("| Metric | Value |");
            writer.println("|--------|-------|");
            writer.println(String.format("| Total Requests | %,d |", totalRequests));
            writer.println(String.format("| Successful Requests | %,d |", successfulRequests));
            writer.println(String.format("| Failed Requests | %,d |", totalFailures));
            writer.println(String.format("| Throughput | %.2f req/s |", throughput));
            writer.println();

            // Response Times table
            writer.println("## Response Times (successful requests)");
            writer.println();
            writer.println("| Percentile | Response Time (ms) |");
            writer.println("|------------|-------------------|");
            writer.println("| Minimum | " + LatencyRecorder.Summary.format(summary.min()) + " |");
            writer.println("| Average | " + LatencyRecorder.Summary.format(summary.mean()) + " |");
            writer.println("| P50 (Median) | " + LatencyRecorder.Summary.format(summary.p50()) + " |");
            writer.println("| P95 | " + LatencyRecorder.Summary.format(summary.p95()) + " |");
            writer.println("| P99 | " + LatencyRecorder.Summary.format(summary.p99()) + " |");
            writer.println("| Maximum | " + LatencyRecorder.Summary.format(summary.max()) + " |");
            writer.println();

            // Certificate Status table
            writer.println("## Certificate Status Distribution");
            writer.println();
            writer.println("| Status | Count |");
            writer.println("|--------|-------|");
            writer.println(String.format("| GOOD | %,d |", goodCount.sum()));
            writer.println(String.format("| REVOKED | %,d |", revokedCount.sum()));
            writer.println(String.format("| UNKNOWN | %,d |", unknownCount.sum()));
            writer.println();
        }
    }

    @Override
    public String getMainCommand() {
        return "ocspstress";
    }

    @Override
    public String getCommandDescription() {
        return "Performs multi-threaded OCSP stress testing against an OCSP responder";
    }

    @Override
    public String getFullHelpText() {
        return getCommandDescription()
                + "\n\nSupports both POST and GET request types. Serial number file can be either:\n"
                + "  - Simple list: one serial number per line (decimal or hex with 0x prefix)\n"
                + "  - Pipe-delimited: serialNumber|issuerDn (from --savecerts flag)\n\n";
    }

    @Override
    protected Logger getLogger() {
        return log;
    }
}
