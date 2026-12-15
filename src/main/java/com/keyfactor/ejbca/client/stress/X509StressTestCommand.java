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
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.KeyManagementException;
import java.security.KeyPair;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.text.SimpleDateFormat;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import javax.net.ssl.SSLContext;

import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;
import com.keyfactor.util.Base64;
import com.keyfactor.util.CertTools;
import com.keyfactor.util.certificate.DnComponents;
import com.keyfactor.util.crypto.algorithm.AlgorithmConstants;
import com.keyfactor.util.crypto.algorithm.AlgorithmTools;
import com.keyfactor.util.keys.KeyTools;

import org.apache.commons.lang3.StringUtils;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.client.methods.HttpPut;
import org.apache.http.entity.ByteArrayEntity;
import org.apache.http.entity.ContentType;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.log4j.Logger;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.util.encoders.DecoderException;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;

/**
 * This class provides the ability to use ERCE to perform a stress test against
 * EJBCA.
 */

public class X509StressTestCommand extends ErceRestCommandBase {

	private static final Logger log = Logger.getLogger(X509StressTestCommand.class);

	private static final String STRESS_TEST_PREFIX_DEFAULT = "ErceStressTest_";
	private static final String COMMAND_URL = "/ejbca/ejbca-rest-api/v1/certificate/pkcs10enroll";
	private static final String REVOKE_URL_PREFIX = "/ejbca/ejbca-rest-api/v1/certificate/";
	private static final String REVOKE_URL_SUFFIX = "/revoke";
	private static final String REVOCATION_REASON = "UNSPECIFIED";
	/** Preparation is split into about this many tasks per processor, so that the processors finish together. */
	private static final int PREPARATION_TASKS_PER_PROCESSOR = 32;
	/** The body of a revocation request. */
	private static final byte[] EMPTY_JSON_OBJECT = "{}".getBytes(StandardCharsets.US_ASCII);

	private static final String CA_ARG = "--ca";
	private static final String CERTIFICATE_PROFILE_ARG = "--certificateprofile";
	private static final String END_ENTITY_PROFILE_ARG = "--endentityprofile";
	private static final String THREADS_ARG = "--threads";
	private static final String CERTS_PER_THREAD_ARG = "--certs";
	private static final String REUSE_KEY_ARG = "--singlekey";
	private static final String PREFIX_ARG = "--prefix";
	private static final String POSTFIX_ARG = "--postfix";
	private static final String KEYALG_ARG = "--keyalg";
	private static final String KEYSPEC_ARG = "--keyspec";
	private static final String SUBJECTDN_ARG = "--subjectdn";
	private static final String SAN_ARG = "--san";
	private static final String HISTORY_ARG = "--history";
	private static final String REVOKE_ARG = "--revoke";
	private static final String BACKDATEREVOKE_ARG = "--backdaterevoke";
	private static final String SAVECERTS_ARG = "--savecerts";
	private static final String REVOKEFILE_ARG = "--revokefile";
	private static final String OUTPUT_FORMAT_ARG = "--outputformat";
	private static final String OUTPUT_FILE_ARG = "--outputfile";
	private static final String PROGRESS_INTERVAL_ARG = "--progressinterval";
	private static final String SAVEKEYS_ARG = "--savekeys";
	private static final String LOADKEYS_ARG = "--loadkeys";

	private static final Set<String> RSA_KEY_SIZES = new LinkedHashSet<>(
			Arrays.asList("1024", "1536", "2048", "3072", "4096", "6144", "8192"));
	private static final Set<String> EC_CURVES = AlgorithmTools.getOnlyNamedEcCurvesMap().keySet();

	// The enrollment requests, as the bytes sent, so that they are not encoded again for every request
	private byte[][][] payloads;
	private String[][] subjectDns;

	// Statistics of the current run, updated by all worker threads
	// The revocation URL up to the serial number, for each issuer DN
	private final Map<String, String> revocationUrlPrefixes = new ConcurrentHashMap<>();
	// Requests started before this value of System.nanoTime(), during the warm-up, are sent but not counted
	private volatile long measureStartNanos;
	private int warmupSeconds;
	// What the warm-up requests are: issuances (with their revocations, if any) or revocations
	private String warmupUnit = "Requests";
	private final LongAdder warmupRequests = new LongAdder();
	private final LongAdder totalSuccessfulIssuances = new LongAdder();
	private final LongAdder totalSuccessfulRevocations = new LongAdder();
	private FailureTracker issuanceFailures;
	private FailureTracker revocationFailures;
	private LatencyRecorder issuanceLatency;
	private LatencyRecorder revocationLatency;

	// Inner class to hold certificate information for saving/loading
	private static class CertificateInfo {
		String serialNumber;
		String issuerDn;

		CertificateInfo(String serialNumber, String issuerDn) {
			this.serialNumber = serialNumber;
			this.issuerDn = issuerDn;
		}

		// Parse from file format: serialNumber|issuerDn
		static CertificateInfo fromString(String line) {
			String[] parts = line.split("\\|", 2);
			if (parts.length == 2) {
				return new CertificateInfo(parts[0], parts[1]);
			}
			return null;
		}

		// Convert to file format: serialNumber|issuerDn
		@Override
		public String toString() {
			return serialNumber + "|" + issuerDn;
		}
	}

	{
		registerParameter(new Parameter(CA_ARG, "CA Name", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Name of the Certificate Authority to test against. Required for certificate issuance, not needed for --revokefile."));
		registerParameter(new Parameter(END_ENTITY_PROFILE_ARG, "End Entity Profile Name", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, "End Entity Profile Name. Required for certificate issuance, not needed for --revokefile."));
		registerParameter(new Parameter(CERTIFICATE_PROFILE_ARG, "Certificate Profile Name", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Certificate Profile Name. Required for certificate issuance, not needed for --revokefile."));
		registerParameter(new Parameter(THREADS_ARG, "Numeric Value", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Number of threads."));
		registerParameter(new Parameter(CERTS_PER_THREAD_ARG, "Numeric Value", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Number CSRs to generate per thread. Required for certificate issuance, not needed for --revokefile."));
		registerParameter(new Parameter(REUSE_KEY_ARG, "", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.FLAG, "Set this flag to use the same key for all CSRs. Be aware that unique public keys must be disabled on the CA."));
		registerParameter(new Parameter(PREFIX_ARG, "prefix", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Optional prefix value for usernames and CNs. Default is '" + STRESS_TEST_PREFIX_DEFAULT + "'"));
		registerParameter(new Parameter(POSTFIX_ARG, "postfix", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Optional postfix value for usernames and CNs. Default is blank."));
		registerParameter(new Parameter(KEYALG_ARG, "cipher", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Key algorithm. Must be one of [ " + AlgorithmConstants.KEYALGORITHM_RSA + ", "
											+ AlgorithmConstants.KEYALGORITHM_EC + ", "
											+ AlgorithmConstants.KEYALGORITHM_ECDSA + ", "
											+ AlgorithmConstants.KEYALGORITHM_MLDSA44 + ", "
											+ AlgorithmConstants.KEYALGORITHM_MLDSA65 + ", "
											+ AlgorithmConstants.KEYALGORITHM_MLDSA87 + " ]. Default is ECDSA."));
		StringBuilder ecCurvesFormatted = new StringBuilder();
		ecCurvesFormatted.append("[");
		for (String curveName : EC_CURVES) {
			ecCurvesFormatted.append(" ").append(curveName).append(",");
		}
		ecCurvesFormatted.deleteCharAt(ecCurvesFormatted.lastIndexOf(","));
		ecCurvesFormatted.append(" ]");
		registerParameter(new Parameter(KEYSPEC_ARG, "Key Specification", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Key Specification.\n If cipher was RSA, must be one of [ 1024, 1536, 2048, 3072, 4096, 6144, 8192 ]. Default is 2048.\n If cipher was EC/ECDSA, must be one of "
						+ ecCurvesFormatted + ". Default is secp256r1.\n Should be omitted for ML-DSA variants."));
		registerParameter(new Parameter(SUBJECTDN_ARG, "Subject DN", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Optional Subject DN for certificates. If a CN attribute is present, the prefix and postfix will be applied to it. Default is 'CN=<prefix>_<threadId>_<certId>_<postfix>'."));
		registerParameter(new Parameter(SAN_ARG, "Subject Alternative Name", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Optional Subject Alternative Name (SAN) for certificates. Format: 'dnsName=example.com' or 'dnsName=example.com,ipAddress=192.168.1.1'. If a dnsName is provided, the prefix and postfix will be applied to it."));
		registerParameter(new Parameter(HISTORY_ARG, "Numeric Value", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Number of additional certificates to issue per end entity with unique keys. This allows testing certificate history in EJBCA. Default is 0 (no additional certificates)."));
		registerParameter(new Parameter(REVOKE_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.FLAG, "Set this flag to revoke certificates after successful issuance. Useful for testing revocation performance and certificate lifecycle."));
		registerParameter(new Parameter(BACKDATEREVOKE_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.FLAG, "Set this flag along with --revoke to use the certificate's notBefore date for revocation instead of the current time. Allows backdated revocation for certificate profiles that permit it."));
		registerParameter(new Parameter(SAVECERTS_ARG, "filename", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Save issued certificate information (serial number and issuer DN) to specified file for later bulk revocation."));
		registerParameter(new Parameter(REVOKEFILE_ARG, "filename", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Perform bulk revocation of certificates listed in the specified file (created with --savecerts). When this flag is used, no new certificates are issued."));
		registerParameter(new Parameter(OUTPUT_FORMAT_ARG, "Output format", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Output format for test results. Options: 'console' (default), 'csv', 'markdown'. When csv or markdown is specified, --outputfile is required."));
		registerParameter(new Parameter(OUTPUT_FILE_ARG, "Output file", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "File path to save test results in CSV or Markdown format. Required when --outputformat is csv or markdown."));
		registerParameter(new Parameter(PROGRESS_INTERVAL_ARG, "Progress interval (seconds)", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Interval in seconds for displaying real-time progress updates. Default: 5 seconds. Set to 0 to disable progress updates."));
		registerParameter(new Parameter(SAVEKEYS_ARG, "directory", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Save all generated private keys to the specified directory as PEM files. Keys are named key_<algorithm>_<keyspec>_<threadId>_<keyIndex>.pem (e.g., key_ecdsa_secp256r1_0_0.pem). Useful for reusing keys in subsequent stress tests."));
		registerParameter(new Parameter(LOADKEYS_ARG, "directory", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Load pre-generated private keys from the specified directory instead of generating new ones. Significantly speeds up stress tests when testing large volumes (e.g., 10 million issuances). Keys should be named key_<algorithm>_<keyspec>_<threadId>_<keyIndex>.pem."));
		registerParameter(new Parameter(StressSupport.NEW_CONNECTION_ARG, "", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.FLAG, StressSupport.NEW_CONNECTION_HELP));
		registerParameter(new Parameter(StressSupport.TIMEOUT_ARG, "seconds", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, StressSupport.TIMEOUT_HELP));
		registerParameter(new Parameter(StressSupport.WARMUP_ARG, "seconds", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, StressSupport.WARMUP_HELP + " The requests are real: "
						+ "certificates issued or revoked during the warm-up stay issued or revoked."));

	}

	@Override
	protected CommandResult execute(ParameterContainer parameters) {
		// Parse output format parameters (before mode check, needed for both modes)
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
		this.warmupSeconds = warmupSeconds;

		// Check if running in bulk revocation mode
		final String revokeFile = parameters.get(REVOKEFILE_ARG);
		final boolean isBulkRevocationMode = !StringUtils.isBlank(revokeFile);

		// Validate required parameters based on mode
		if (!isBulkRevocationMode) {
			// Enrollment mode: require CA, profiles, and certs parameters
			if (StringUtils.isBlank(parameters.get(CA_ARG))) {
				log.error(CA_ARG + " is required for certificate issuance. Use --help for more information.");
				return CommandResult.CLI_FAILURE;
			}
			if (StringUtils.isBlank(parameters.get(END_ENTITY_PROFILE_ARG))) {
				log.error(END_ENTITY_PROFILE_ARG + " is required for certificate issuance. Use --help for more information.");
				return CommandResult.CLI_FAILURE;
			}
			if (StringUtils.isBlank(parameters.get(CERTIFICATE_PROFILE_ARG))) {
				log.error(CERTIFICATE_PROFILE_ARG + " is required for certificate issuance. Use --help for more information.");
				return CommandResult.CLI_FAILURE;
			}
			if (StringUtils.isBlank(parameters.get(CERTS_PER_THREAD_ARG))) {
				log.error(CERTS_PER_THREAD_ARG + " is required for certificate issuance. Use --help for more information.");
				return CommandResult.CLI_FAILURE;
			}
		}

		// Parse thread count (required for both modes)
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

		// Parse revocation flags
		final boolean backdateRevocation = parameters.containsKey(BACKDATEREVOKE_ARG);

		// If --revokefile is specified, perform bulk revocation instead of enrollment
		if (isBulkRevocationMode) {
			return performBulkRevocation(revokeFile, backdateRevocation, numberOfThreads, outputFormat, outputFile, progressInterval,
					newConnection, timeoutSeconds);
		}

		// Below this point: enrollment mode only
		final String endEntityProfileName = parameters.get(END_ENTITY_PROFILE_ARG);
		final String certificateProfileName = parameters.get(CERTIFICATE_PROFILE_ARG);
		final String caName = parameters.get(CA_ARG);
		final String prefix;
		if(parameters.containsKey(PREFIX_ARG)) {
			prefix = parameters.get(PREFIX_ARG);
		} else {
			prefix = STRESS_TEST_PREFIX_DEFAULT;
		}
		final String postfix;
		if(parameters.containsKey(POSTFIX_ARG)) {
			postfix = parameters.get(POSTFIX_ARG);
		} else {
			postfix = "";
		}

		final String subjectDn;
		if(parameters.containsKey(SUBJECTDN_ARG)) {
			subjectDn = parameters.get(SUBJECTDN_ARG);
		} else {
			subjectDn = null;
		}

		final String subjectAltName;
		if(parameters.containsKey(SAN_ARG)) {
			subjectAltName = parameters.get(SAN_ARG);
		} else {
			subjectAltName = null;
		}

		final int historyCount;
		if(parameters.containsKey(HISTORY_ARG)) {
			try {
				historyCount = Integer.parseInt(parameters.get(HISTORY_ARG));
			} catch (NumberFormatException e) {
				log.error(HISTORY_ARG + " was not a numeric value");
				return CommandResult.CLI_FAILURE;
			}
			if (historyCount < 0) {
				log.error(HISTORY_ARG + " must be a non-negative value");
				return CommandResult.CLI_FAILURE;
			}
		} else {
			historyCount = 0;
		}

		final boolean revokeAfterIssuance = parameters.containsKey(REVOKE_ARG);
		final String saveCertsFile = parameters.get(SAVECERTS_ARG);
		final String saveKeysDir = parameters.get(SAVEKEYS_ARG);
		final String loadKeysDir = parameters.get(LOADKEYS_ARG);

		// Validate key directory parameters
		if (!StringUtils.isBlank(saveKeysDir) && !StringUtils.isBlank(loadKeysDir)) {
			log.error("Cannot use both " + SAVEKEYS_ARG + " and " + LOADKEYS_ARG + " at the same time.");
			return CommandResult.CLI_FAILURE;
		}

		if (!StringUtils.isBlank(saveKeysDir)) {
			File keysDir = new File(saveKeysDir);
			if (!keysDir.exists()) {
				if (!keysDir.mkdirs()) {
					log.error("Failed to create keys directory: " + saveKeysDir);
					return CommandResult.CLI_FAILURE;
				}
				log.info("Created keys directory: " + saveKeysDir);
			} else if (!keysDir.isDirectory()) {
				log.error(SAVEKEYS_ARG + " must be a directory: " + saveKeysDir);
				return CommandResult.CLI_FAILURE;
			}
		}

		if (!StringUtils.isBlank(loadKeysDir)) {
			File keysDir = new File(loadKeysDir);
			if (!keysDir.exists() || !keysDir.isDirectory()) {
				log.error(LOADKEYS_ARG + " directory does not exist: " + loadKeysDir);
				return CommandResult.CLI_FAILURE;
			}
		}

		// Parse and validate key algorithm
		String keyAlg = parameters.get(KEYALG_ARG);
		if (keyAlg == null) {
			keyAlg = AlgorithmConstants.KEYALGORITHM_ECDSA; // Default to ECDSA
		} else {
			switch (keyAlg.toUpperCase()) {
			case "RSA":
				keyAlg = AlgorithmConstants.KEYALGORITHM_RSA;
				break;
			case "EC":
			case "ECDSA":
				keyAlg = AlgorithmConstants.KEYALGORITHM_ECDSA;
				break;
			case AlgorithmConstants.KEYALGORITHM_MLDSA44:
				keyAlg = AlgorithmConstants.KEYALGORITHM_MLDSA44;
				break;
			case AlgorithmConstants.KEYALGORITHM_MLDSA65:
				keyAlg = AlgorithmConstants.KEYALGORITHM_MLDSA65;
				break;
			case AlgorithmConstants.KEYALGORITHM_MLDSA87:
				keyAlg = AlgorithmConstants.KEYALGORITHM_MLDSA87;
				break;
			default:
				log.error("Key Algorithm " + keyAlg + " was unknown.");
				return CommandResult.CLI_FAILURE;
			}
		}

		// Parse and validate key specification
		String keySpec = parameters.get(KEYSPEC_ARG);
		if (keySpec == null) {
			// Set defaults based on algorithm
			if (AlgorithmConstants.KEYALGORITHM_RSA.equals(keyAlg)) {
				keySpec = "2048";
			} else if (AlgorithmConstants.KEYALGORITHM_ECDSA.equals(keyAlg) || AlgorithmConstants.KEYALGORITHM_EC.equals(keyAlg)) {
				keySpec = "secp256r1";
			}
			// ML-DSA variants don't need a keySpec
		} else {
			// Validate key specification based on algorithm
			if (AlgorithmConstants.KEYALGORITHM_RSA.equals(keyAlg)) {
				if (!RSA_KEY_SIZES.contains(keySpec)) {
					log.error("Key size " + keySpec + " is invalid for RSA Keys.");
					return CommandResult.CLI_FAILURE;
				}
			} else if (AlgorithmConstants.KEYALGORITHM_ECDSA.equals(keyAlg) || AlgorithmConstants.KEYALGORITHM_EC.equals(keyAlg)) {
				if (!EC_CURVES.contains(keySpec)) {
					log.error(keySpec + " is not a known EC curve.");
					return CommandResult.CLI_FAILURE;
				}
			}
		}

		final String restUrl = "https://" + getHostname() + COMMAND_URL;

		final int requestPerThread;
		try {
			requestPerThread = Integer.parseInt(parameters.get(CERTS_PER_THREAD_ARG));
		} catch (NumberFormatException e) {
			log.error(CERTS_PER_THREAD_ARG + " was not a numeric value");
			return CommandResult.CLI_FAILURE;
		}
		if (requestPerThread < 1) {
			log.error(CERTS_PER_THREAD_ARG + " must be a positive value");
			return CommandResult.CLI_FAILURE;
		}

		final boolean singleKey = parameters.containsKey(REUSE_KEY_ARG);

		try {
			generatePayloads(numberOfThreads, requestPerThread, caName, certificateProfileName, endEntityProfileName, singleKey, prefix, postfix, keyAlg, keySpec, subjectDn, subjectAltName, historyCount, saveKeysDir, loadKeysDir);
		} catch (IllegalStateException e) {
			getLogger().error("Failed to generate payloads: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}
		log.info("All CSR payloads transferred to caches..\n\nPreparing orbital bombardment in....");
		try {
			for (int i = 3; i > 0; --i) {
				log.info(i + "...");
				Thread.sleep(500);
			}
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			getLogger().error("Stress test interrupted: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}
		
		log.info("\nWeapons free. Fire for effect.");

		// Calculate total payloads per thread considering history certificates
		final int certsPerEntity = 1 + historyCount;
		final int totalPayloadsPerThread = requestPerThread * certsPerEntity;
		final long expectedTotalCerts = (long) numberOfThreads * requestPerThread * certsPerEntity;

		resetStatistics();
		warmupUnit = revokeAfterIssuance ? "Issuances, with their revocations," : "Issuances";

		SSLContext sslContext;
		try {
			sslContext = getSslContext();
		} catch (KeyStoreException | KeyManagementException | UnrecoverableKeyException | NoSuchAlgorithmException e) {
			getLogger().error("Failed to set up TLS context: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}

		final Thread progressThread = startProgressThread(progressInterval, () -> {
			final long completed = getCompletedIssuances();
			if (revokeAfterIssuance) {
				return String.format("%d/%d certs (%d successful, %d failed), %d revoked (%d successful, %d failed)",
						completed, countedTotal(expectedTotalCerts), totalSuccessfulIssuances.sum(), issuanceFailures.getTotal(),
						totalSuccessfulRevocations.sum() + revocationFailures.getTotal(),
						totalSuccessfulRevocations.sum(), revocationFailures.getTotal());
			}
			return String.format("%d/%d certs (%d successful, %d failed)", completed, countedTotal(expectedTotalCerts),
					totalSuccessfulIssuances.sum(), issuanceFailures.getTotal());
		}, this::getCompletedIssuances, "certs/s");

		final ExecutorService workers = StressSupport.newWorkerPool(numberOfThreads, "erce-stress");
		final boolean keepCertificates = !StringUtils.isBlank(saveCertsFile);
		final List<CertificateInfo> allIssuedCertificates = new ArrayList<>();
		final long startNanos;
		final long endNanos;
		try (CloseableHttpClient httpClient = StressSupport.newHttpClient(sslContext, getHostnameVerifier(), numberOfThreads, newConnection,
				timeoutSeconds)) {
			startNanos = System.nanoTime();
			startMeasuringAfterWarmup(startNanos);
			final List<CompletableFuture<List<CertificateInfo>>> futures = new ArrayList<>();
			for (int threadNumber = 0; threadNumber < numberOfThreads; ++threadNumber) {
				final int row = threadNumber;
				futures.add(CompletableFuture.supplyAsync(() -> {
					// Kept only for --savecerts: with millions of certificates, the list takes a lot of memory
					final List<CertificateInfo> issuedCertificates = keepCertificates ? new ArrayList<>() : null;
					for (int i = 0; i < totalPayloadsPerThread; ++i) {
						issue(httpClient, restUrl, row, i, revokeAfterIssuance, backdateRevocation, issuedCertificates);
					}
					return issuedCertificates != null ? issuedCertificates : List.of();
				}, workers));
			}
			for (CompletableFuture<List<CertificateInfo>> future : futures) {
				try {
					allIssuedCertificates.addAll(future.get());
				} catch (ExecutionException e) {
					log.error("A stress test thread failed.", e.getCause());
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					log.error("Stress test interrupted.");
					break;
				}
			}
			endNanos = System.nanoTime();
		} catch (IOException e) {
			log.error("Failed to close the HTTP client: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		} finally {
			workers.shutdownNow();
			stopProgressThread(progressThread);
		}

		log.info("Fire mission complete. Weapons hold.\n");

		issuanceFailures.report("Issuance failures by kind", log::info);
		revocationFailures.report("Revocation failures by kind", log::info);

		final long totalEntities = (long) numberOfThreads * requestPerThread;
		final long successfulIssuances = totalSuccessfulIssuances.sum();
		final long successfulRevocations = totalSuccessfulRevocations.sum();
		final long duration = measuredMillis(endNanos);
		final double executionTime = duration / 1000.0;
		final LatencyRecorder.Summary issuanceSummary = issuanceLatency.summarize();
		final LatencyRecorder.Summary revocationSummary = revocationLatency.summarize();
		log.info("");
		reportWarmup(endNanos);
		log.info("Total execution time: " + executionTime + " seconds" + (warmupSeconds > 0 ? ", after the warm-up." : "."));
		if (executionTime > 0) {
			log.info("Throughput: " + String.format("%.2f", successfulIssuances / executionTime)
					+ " certificates issued per second.");
		}
		log.info(successfulIssuances + " certificates were successfully issued, with " + issuanceFailures.getTotal()
				+ " issuance failures.");
		if (successfulIssuances > 0) {
			log.info("Issuance latency of successful requests (ms):");
			issuanceSummary.toReportLines().forEach(log::info);
		}
		if (revokeAfterIssuance) {
			log.info(successfulRevocations + " certificates were successfully revoked, with "
					+ revocationFailures.getTotal() + " revocation failures.");
			if (successfulRevocations > 0) {
				log.info("Revocation latency of successful requests (ms):");
				revocationSummary.toReportLines().forEach(log::info);
			}
		}
		if (historyCount > 0) {
			log.info("Total end entities: " + totalEntities + " (" + certsPerEntity + " certificate(s) per entity).");
		}

		// Save certificates if requested
		if (!StringUtils.isBlank(saveCertsFile) && !allIssuedCertificates.isEmpty()) {
			saveCertificatesToFile(allIssuedCertificates, saveCertsFile);
		}

		// Write results to file if requested
		if (outputFormat.equals("csv")) {
			try {
				writeIssuanceResultsToCsv(outputFile, countedTotal(expectedTotalCerts), successfulIssuances, issuanceFailures.getTotal(),
						successfulRevocations, revocationFailures.getTotal(), duration, revokeAfterIssuance,
						issuanceSummary, revocationSummary);
				log.info("Results saved to " + outputFile);
			} catch (IOException e) {
				log.error("Failed to write CSV results to file: " + e.getMessage());
				return CommandResult.CLI_FAILURE;
			}
		} else if (outputFormat.equals("markdown")) {
			try {
				writeIssuanceResultsToMarkdown(outputFile, countedTotal(expectedTotalCerts), successfulIssuances,
						issuanceFailures.getTotal(), successfulRevocations, revocationFailures.getTotal(), duration,
						revokeAfterIssuance, issuanceSummary, revocationSummary);
				log.info("Results saved to " + outputFile);
			} catch (IOException e) {
				log.error("Failed to write Markdown results to file: " + e.getMessage());
				return CommandResult.CLI_FAILURE;
			}
		}

		// Some failures are expected in a stress test, but a run where nothing worked has failed
		if (successfulIssuances == 0) {
			log.error("No certificate was issued.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (revokeAfterIssuance && successfulRevocations == 0) {
			log.error("No certificate was revoked.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * Sends one pre-generated enrollment request, and revokes the issued certificate if requested.
	 *
	 * @param issuedCertificates where the issued certificate is added, or null if it need not be kept
	 */
	private void issue(final CloseableHttpClient httpClient, final String restUrl, final int row, final int i,
			final boolean revokeAfterIssuance, final boolean backdateRevocation,
			final List<CertificateInfo> issuedCertificates) {
		final HttpPost request = new HttpPost(restUrl);
		request.setEntity(new ByteArrayEntity(payloads[row][i], ContentType.APPLICATION_JSON));
		// connect to EJBCA and send the CSR and get an issued certificate back
		final RestResponse response;
		final long requestStart = System.nanoTime();
		try {
			response = send(httpClient, request);
		} catch (RestCallException e) {
			recordFailure(issuanceFailures, countCompletedRequest(), describeException(e), failurePrefix(row, i) + " - " + e.getMessage());
			return;
		}
		final long elapsedNanos = System.nanoTime() - requestStart;
		final boolean counted = countCompletedRequest();
		final int statusCode = response.getStatusCode();
		if (statusCode != 200 && statusCode != 201) {
			recordFailure(issuanceFailures, counted, "HTTP " + statusCode, failurePrefix(row, i) + " - Return code was: " + statusCode
					+ ": " + response.getBody());
			return;
		}
		try {
			final JsonObject actualJsonObject = JsonUtil.parseObject(response.getBody());
			final JsonElement base64cert = actualJsonObject.get("certificate");
			if (base64cert == null || !base64cert.isJsonPrimitive()) {
				throw new JsonParseException("The response contains no certificate");
			}
			byte[] certBytes = Base64.decode(base64cert.getAsString().getBytes(StandardCharsets.US_ASCII));
			X509Certificate certificate = CertTools.getCertfromByteArray(certBytes, X509Certificate.class);

			// Track issued certificate
			String serialNumber = CertTools.getSerialNumberAsString(certificate);
			String issuerDn = CertTools.getIssuerDN(certificate);
			if (issuedCertificates != null) {
				issuedCertificates.add(new CertificateInfo(serialNumber, issuerDn));
			}
			// Only now has the certificate been issued successfully
			if (counted) {
				issuanceLatency.recordNanos(elapsedNanos);
				totalSuccessfulIssuances.increment();
			}

			// Revoke if requested
			if (revokeAfterIssuance) {
				revokeCertificate(httpClient, certificate, issuerDn, serialNumber, backdateRevocation, row, i, counted);
			}
		} catch (JsonParseException | DecoderException | CertificateParsingException e) {
			recordFailure(issuanceFailures, counted, "Unparsable certificate",
					failurePrefix(row, i) + " - Failed to parse certificate: " + e.getMessage());
		}
	}

	/** Records a failure, unless the request was sent during the warm-up. */
	private static void recordFailure(final FailureTracker tracker, final boolean counted, final String category,
			final String message) {
		if (counted) {
			tracker.record(category, message);
		}
	}

	/** @return the start of a failure message, naming the thread, iteration and CN of the request */
	private String failurePrefix(final int row, final int i) {
		return "Thread ID: " + row + ", Iteration: " + i + extractCNForErrorMessage(subjectDns[row][i]);
	}

	/** @return a failure category for a request that got no response, such as "Request error: SocketTimeoutException" */
	private static String describeException(final RestCallException e) {
		return "Request error: " + (e.getCause() != null ? e.getCause().getClass().getSimpleName()
				: e.getClass().getSimpleName());
	}

	/** Starts the warm-up: requests are counted from {@link #warmupSeconds} after startNanos. */
	private void startMeasuringAfterWarmup(final long startNanos) {
		measureStartNanos = startNanos + TimeUnit.SECONDS.toNanos(warmupSeconds);
	}

	/**
	 * @return true if a request completed now is counted, false if it completed during the warm-up, when it is counted
	 *         as a warm-up request
	 */
	private boolean countCompletedRequest() {
		if (System.nanoTime() - measureStartNanos >= 0) {
			return true;
		}
		warmupRequests.increment();
		return false;
	}

	/** @return the number of requests of a total that are part of the results: those not completed in the warm-up */
	private long countedTotal(final long total) {
		return total - warmupRequests.sum();
	}

	/** @return the measured time from the end of the warm-up until endNanos, in milliseconds; 0 if the test ended during it */
	private long measuredMillis(final long endNanos) {
		return Math.max(0, TimeUnit.NANOSECONDS.toMillis(endNanos - measureStartNanos));
	}

	/** Logs how many requests were sent during the warm-up, if there was one, and whether the test ended during it. */
	private void reportWarmup(final long endNanos) {
		if (warmupSeconds > 0) {
			log.info(warmupUnit + " during the " + warmupSeconds + " second warm-up, not counted: " + warmupRequests.sum());
			if (endNanos - measureStartNanos < 0) {
				log.info("The test ended during the warm-up, so nothing was measured.");
			}
		}
	}

	/** @return the number of issuance requests that have been answered or have failed, not those still in flight */
	private long getCompletedIssuances() {
		return totalSuccessfulIssuances.sum() + issuanceFailures.getTotal();
	}

	private void resetStatistics() {
		warmupRequests.reset();
		startMeasuringAfterWarmup(System.nanoTime());
		totalSuccessfulIssuances.reset();
		totalSuccessfulRevocations.reset();
		issuanceFailures = new FailureTracker(log);
		revocationFailures = new FailureTracker(log);
		issuanceLatency = new LatencyRecorder();
		revocationLatency = new LatencyRecorder();
	}

	/**
	 * Starts a daemon thread that prints the progress every interval, or returns null if the interval is 0.
	 *
	 * @param status the progress, without the rate
	 * @param completed the number of completed requests, for the rate
	 * @param unit the unit of the rate
	 */
	private Thread startProgressThread(final int progressInterval, final Supplier<String> status,
			final LongSupplier completed, final String unit) {
		if (progressInterval <= 0) {
			return null;
		}
		final Thread progressThread = new Thread(() -> {
			long lastCompleted = 0;
			long lastTime = System.nanoTime();
			while (!Thread.currentThread().isInterrupted()) {
				try {
					Thread.sleep(progressInterval * 1000L);
				} catch (InterruptedException e) {
					break;
				}
				final long currentTime = System.nanoTime();
				final long measureStart = measureStartNanos;
				if (currentTime - measureStart < 0) {
					System.out.printf("Progress: warming up, %d requests completed%n", warmupRequests.sum());
					continue;
				}
				final long currentCompleted = completed.getAsLong();
				// The first interval after the warm-up starts when the warm-up ends
				final long intervalStart = lastTime - measureStart < 0 ? measureStart : lastTime;
				final double intervalSeconds = (currentTime - intervalStart) / 1e9;
				final double rate = intervalSeconds > 0 ? (currentCompleted - lastCompleted) / intervalSeconds : 0;
				System.out.printf("Progress: %s - %.2f %s%n", status.get(), rate, unit);
				lastCompleted = currentCompleted;
				lastTime = currentTime;
			}
		}, "erce-stress-progress");
		progressThread.setDaemon(true);
		progressThread.start();
		return progressThread;
	}

	private static void stopProgressThread(final Thread progressThread) {
		if (progressThread != null) {
			progressThread.interrupt();
		}
	}

	@Override
	public String getFullHelpText() {
        return getCommandDescription() + "\n\n" +
                "This command will spin up an n number of threads, which will submit an x number of pre-generated CSRs each against the given CA.\n" +
                "By default, keys generated for each CSR will use ECDSA with the secp256r1 curve.\n" +
                "You can configure the key algorithm using " + KEYALG_ARG + " (RSA, ECDSA, ML-DSA-44, ML-DSA-65, ML-DSA-87) " +
                "and key specification using " + KEYSPEC_ARG + " (RSA key size or EC curve name).\n\n" +
                "KEY REUSE FOR LARGE-SCALE TESTING:\n" +
                "For large-scale stress tests (e.g., 10 million issuances), key generation can be a bottleneck.\n" +
                "Use " + SAVEKEYS_ARG + " <directory> to save generated private keys to PEM files during the first run.\n" +
                "Use " + LOADKEYS_ARG + " <directory> to load pre-generated keys in subsequent runs, significantly reducing preparation time.\n" +
                "Keys are named key_<algorithm>_<keyspec>_<threadId>_<keyIndex>.pem (e.g., key_ecdsa_secp256r1_0_0.pem, key_rsa_2048_0_0.pem, key_ml-dsa-44_0_0.pem).\n\n" +
                "To allow for easy cleaning of the database afterwards, all end entities will have their usernames prefixed with "
                + STRESS_TEST_PREFIX_DEFAULT + " by default.\n" +
                "You can then clean the database using the following SQL commands: \n" +
                "    " + "DELETE FROM CertificateData WHERE username LIKE '" + STRESS_TEST_PREFIX_DEFAULT + "%';\n" +
                "    " + "DELETE FROM UserData WHERE username LIKE '" + STRESS_TEST_PREFIX_DEFAULT + "%';\n" +
                "Note that audit logs should not be cleaned during this process.\n\n" +
                "DO NOT use this command in a production database.\n";
	}

	@Override
	public String getMainCommand() {
		return "stress";
	}

	@Override
	public String getCommandDescription() {
		return "Stress test command - will submit a multitude of certificate requests to EJBCA in parallel.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}

	private void generatePayloads(final int numberOfThreads, final int requestPerThread, final String caName,
			final String certificateProfileName, final String endEntityProfileName, final boolean singleKey, final String prefix, final String postfix, final String keyAlg, final String keySpec, final String customSubjectDn, final String customSubjectAltName, final int historyCount, final String saveKeysDir, final String loadKeysDir) {
		// Calculate total certificates: base certificates + additional history certificates
		final int certsPerEntity = 1 + historyCount;
		final int totalCertsPerThread = requestPerThread * certsPerEntity;

		log.info("Will submit a total of " + (requestPerThread * numberOfThreads * certsPerEntity) + " CSRs, using " + numberOfThreads
				+ " threads.");
		if (historyCount > 0) {
			log.info("Certificate history testing enabled: " + certsPerEntity + " certificate(s) per end entity (" + historyCount + " additional).");
		}

		// Log key loading/saving mode
		if (!StringUtils.isBlank(loadKeysDir)) {
			log.info("Loading pre-generated keys from: " + loadKeysDir);
		} else if (!StringUtils.isBlank(saveKeysDir)) {
			log.info("Will save generated keys to: " + saveKeysDir);
		}

		final long totalPayloads = (long) numberOfThreads * totalCertsPerThread;
		// Key generation and signing use the CPU only, so one generator per processor is enough. The end entities are
		// split into chunks, so that all processors are used whatever the number of worker threads.
		final int generators = Runtime.getRuntime().availableProcessors();
		final int chunk = (int) Math.max(1, Math.min(requestPerThread,
				(long) numberOfThreads * requestPerThread / ((long) generators * PREPARATION_TASKS_PER_PROCESSOR)));
		log.info("Pre generating CSR payloads, using " + generators + " thread(s)...");
		this.payloads = new byte[numberOfThreads][totalCertsPerThread][];
		this.subjectDns = new String[numberOfThreads][totalCertsPerThread];
		// With --singlekey, every CSR uses the key of the first one
		final KeyPair sharedKey = singleKey
				? obtainKeyPair(keyAlg, keySpec, saveKeysDir, loadKeysDir, 0, 0)
				: null;
		final AtomicLong generated = new AtomicLong();
		final AtomicInteger loggedTenths = new AtomicInteger();
		final ExecutorService pool = StressSupport.newWorkerPool(generators, "erce-stress-prepare");
		try {
			// Completed tasks are taken as they finish, so that the first failure stops the preparation
			final CompletionService<Void> tasks = new ExecutorCompletionService<>(pool);
			int taskCount = 0;
			for (int row = 0; row < numberOfThreads; ++row) {
				for (int first = 0; first < requestPerThread; first += chunk) {
					final int i = row;
					final int from = first;
					final int to = Math.min(first + chunk, requestPerThread);
					taskCount++;
					tasks.submit(() -> {
						generateEntities(i, from, to, certsPerEntity, caName, certificateProfileName,
								endEntityProfileName, sharedKey, prefix, postfix, keyAlg, keySpec, customSubjectDn,
								customSubjectAltName, saveKeysDir, loadKeysDir, () -> {
									// Log each tenth of the payloads once, whichever thread completes it
									final int tenths = (int) (generated.incrementAndGet() * 10 / totalPayloads);
									for (int logged = loggedTenths.get(); logged < tenths; logged = loggedTenths.get()) {
										if (loggedTenths.compareAndSet(logged, logged + 1)) {
											log.info((logged + 1) * 10 + " % done.");
										}
									}
								});
						return null;
					});
				}
			}
			for (int t = 0; t < taskCount; t++) {
				tasks.take().get();
			}
		} catch (ExecutionException e) {
			if (e.getCause() instanceof IllegalStateException) {
				throw (IllegalStateException) e.getCause();
			}
			throw new IllegalStateException("Could not generate CSR bucket.", e.getCause());
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException("Interrupted while generating CSRs.", e);
		} finally {
			pool.shutdownNow();
		}
	}

	/**
	 * Generates the payloads of the end entities from (inclusive) to to (exclusive) of one worker thread, calling done
	 * after each payload.
	 */
	private void generateEntities(final int i, final int from, final int to, final int certsPerEntity, final String caName,
			final String certificateProfileName, final String endEntityProfileName, final KeyPair sharedKey,
			final String prefix, final String postfix, final String keyAlg, final String keySpec,
			final String customSubjectDn, final String customSubjectAltName, final String saveKeysDir,
			final String loadKeysDir, final Runnable done) throws IOException {
		final String password = "foo123";
		int payloadIndex = from * certsPerEntity;
		for (int j = from; j < to; ++j) {
			final String endEntityName = prefix + "_" + i + "_" + j + (StringUtils.isEmpty(postfix) ? "" : "_" + postfix);
			final String subjectDn;
			final String subjectAltName;

			if (customSubjectAltName != null) {
				// Use custom SAN and apply prefix/postfix to dnsName if present
				subjectAltName = applyPrefixPostfixToSAN(customSubjectAltName, prefix, postfix, i, j);

				if (customSubjectDn != null) {
					// Both SAN and DN provided: use custom DN with prefix/postfix
					subjectDn = applyPrefixPostfixToCN(customSubjectDn, prefix, postfix, i, j);
				} else {
					// Only SAN provided: use empty subject DN
					subjectDn = "";
				}
			} else {
				// No SAN provided
				subjectAltName = null;

				if (customSubjectDn != null) {
					// Only DN provided: use custom DN with prefix/postfix
					subjectDn = applyPrefixPostfixToCN(customSubjectDn, prefix, postfix, i, j);
				} else {
					// Neither SAN nor DN provided: default behavior with CN
					subjectDn = "CN=" + endEntityName;
				}
			}

			// Generate certificates for this end entity (1 base + historyCount additional)
			for (int h = 0; h < certsPerEntity; ++h) {
				final KeyPair keyPair = sharedKey != null ? sharedKey
						: obtainKeyPair(keyAlg, keySpec, saveKeysDir, loadKeysDir, i, payloadIndex);
				// Handle empty subject DN when only SAN is provided
				final X500Name userDN = StringUtils.isBlank(subjectDn) ? new X500Name("") : DnComponents.stringToBcX500Name(subjectDn);
				final PKCS10CertificationRequest pkcs10 = generateCertificateRequest(
						userDN, keyPair, keyAlg, subjectAltName);
				final StringWriter pemout = new StringWriter();
				JcaPEMWriter pm = new JcaPEMWriter(pemout);
				pm.writeObject(pkcs10);
				pm.close();
				final String p10pem = pemout.toString();
				final JsonObject param = new JsonObject();
				param.addProperty("certificate_request", p10pem);
				param.addProperty("certificate_profile_name", certificateProfileName);
				param.addProperty("end_entity_profile_name", endEntityProfileName);
				param.addProperty("certificate_authority_name", caName);
				param.addProperty("username", endEntityName);
				param.addProperty("password", password);
				param.addProperty("include_chain", "false");
				this.payloads[i][payloadIndex] = param.toString().getBytes(StandardCharsets.UTF_8);
				this.subjectDns[i][payloadIndex] = subjectDn;
				payloadIndex++;
				done.run();
			}
		}
	}

	/**
	 * Loads the key pair for a payload from --loadkeys, or generates it and saves it to --savekeys if given.
	 *
	 * @param threadId the worker thread, which is part of the key file name
	 * @param keyIndex the payload of that thread, which is part of the key file name
	 */
	private KeyPair obtainKeyPair(final String keyAlg, final String keySpec, final String saveKeysDir,
			final String loadKeysDir, final int threadId, final int keyIndex) {
		if (!StringUtils.isBlank(loadKeysDir)) {
			final KeyPair keyPair = loadKeyPair(loadKeysDir, keyAlg, keySpec, threadId, keyIndex);
			if (keyPair == null) {
				throw new IllegalStateException("Could not load key pair from " + loadKeysDir + " for thread " + threadId + ", index " + keyIndex);
			}
			return keyPair;
		}
		final KeyPair keyPair;
		try {
			keyPair = KeyTools.genKeys(keySpec, keyAlg);
		} catch (InvalidAlgorithmParameterException e) {
			throw new IllegalStateException("Could not generate key pairs.", e);
		}
		if (!StringUtils.isBlank(saveKeysDir)) {
			saveKeyPair(keyPair, saveKeysDir, keyAlg, keySpec, threadId, keyIndex);
		}
		return keyPair;
	}

	/**
	 * Build the key filename with algorithm and keyspec information.
	 */
	private String buildKeyFilename(String directory, String keyAlg, String keySpec, int threadId, int keyIndex) {
		// Normalize the algorithm name for the filename
		String algName = keyAlg.toLowerCase().replace("_", "-");
		// For ML-DSA variants, keySpec is null, so we just use the algorithm name
		String specPart = (keySpec != null) ? "_" + keySpec.toLowerCase() : "";
		return directory + File.separator + "key_" + algName + specPart + "_" + threadId + "_" + keyIndex + ".pem";
	}

	/**
	 * Save a key pair to a PEM file in the specified directory.
	 */
	private void saveKeyPair(KeyPair keyPair, String directory, String keyAlg, String keySpec, int threadId, int keyIndex) {
		String filename = buildKeyFilename(directory, keyAlg, keySpec, threadId, keyIndex);
		try (JcaPEMWriter pemWriter = new JcaPEMWriter(new FileWriter(filename))) {
			pemWriter.writeObject(keyPair.getPrivate());
			pemWriter.writeObject(keyPair.getPublic());
		} catch (IOException e) {
			throw new IllegalStateException("Failed to save key pair to " + filename, e);
		}
	}

	/**
	 * Load a key pair from a PEM file in the specified directory.
	 */
	private KeyPair loadKeyPair(String directory, String keyAlg, String keySpec, int threadId, int keyIndex) {
		String filename = buildKeyFilename(directory, keyAlg, keySpec, threadId, keyIndex);
		File keyFile = new File(filename);
		if (!keyFile.exists()) {
			log.error("Key file not found: " + filename);
			return null;
		}

		try (PEMParser pemParser = new PEMParser(new FileReader(filename))) {
			JcaPEMKeyConverter converter = new JcaPEMKeyConverter().setProvider(BouncyCastleProvider.PROVIDER_NAME);
			Object object = pemParser.readObject();

			if (object instanceof PEMKeyPair) {
				return converter.getKeyPair((PEMKeyPair) object);
			} else if (object instanceof org.bouncycastle.asn1.pkcs.PrivateKeyInfo) {
				// Handle private key info - need to also read public key
				java.security.PrivateKey privateKey = converter.getPrivateKey((org.bouncycastle.asn1.pkcs.PrivateKeyInfo) object);
				Object publicKeyObj = pemParser.readObject();
				if (publicKeyObj instanceof org.bouncycastle.asn1.x509.SubjectPublicKeyInfo) {
					java.security.PublicKey publicKey = converter.getPublicKey((org.bouncycastle.asn1.x509.SubjectPublicKeyInfo) publicKeyObj);
					return new KeyPair(publicKey, privateKey);
				}
			}

			log.error("Unexpected key format in file: " + filename);
			return null;
		} catch (IOException e) {
			log.error("Failed to load key pair from " + filename + ": " + e.getMessage());
			return null;
		}
	}

	private static PKCS10CertificationRequest generateCertificateRequest(final X500Name userDN, final KeyPair keyPair, final String keyAlg, final String subjectAltName) throws IOException {
		try {
			final PublicKey publicKey = keyPair.getPublic();
			final String sigAlg;

			// Determine signature algorithm based on key algorithm
			if (AlgorithmConstants.KEYALGORITHM_RSA.equals(keyAlg)) {
				sigAlg = "SHA256WithRSA";
			} else if (AlgorithmConstants.KEYALGORITHM_ECDSA.equals(keyAlg) || AlgorithmConstants.KEYALGORITHM_EC.equals(keyAlg)) {
				sigAlg = "SHA256WithECDSA";
			} else if (AlgorithmConstants.KEYALGORITHM_MLDSA44.equals(keyAlg)) {
				sigAlg = "ML-DSA-44";
			} else if (AlgorithmConstants.KEYALGORITHM_MLDSA65.equals(keyAlg)) {
				sigAlg = "ML-DSA-65";
			} else if (AlgorithmConstants.KEYALGORITHM_MLDSA87.equals(keyAlg)) {
				sigAlg = "ML-DSA-87";
			} else {
				// Fall back to AlgorithmTools for automatic detection
				List<String> sigAlgs = AlgorithmTools.getSignatureAlgorithms(publicKey);
				if (sigAlgs.isEmpty()) {
					throw new IllegalStateException("Unable to determine signature algorithm for key type: " + publicKey.getClass().getName());
				}
				if (publicKey instanceof RSAPublicKey) {
					sigAlg = "SHA256WithRSA"; // Avoid SHA1WithRSA
				} else {
					sigAlg = sigAlgs.get(0);
				}
			}

			// Add SAN extension if provided
			ExtensionsGenerator extensionsGenerator = new ExtensionsGenerator();
			if (!StringUtils.isBlank(subjectAltName)) {
				GeneralNames san = DnComponents.getGeneralNamesFromAltName(subjectAltName);
				extensionsGenerator.addExtension(Extension.subjectAlternativeName, false, san);
			}

			DERSet attributes;
			if (!extensionsGenerator.isEmpty()) {
				final Extensions extensions = extensionsGenerator.generate();
				// Add the extension(s) to the PKCS#10 request as a pkcs_9_at_extensionRequest
				ASN1EncodableVector extensionattr = new ASN1EncodableVector();
				extensionattr.add(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest);
				extensionattr.add(new DERSet(extensions));
				// Complete the Attribute section of the request, the set (Attributes) contains one sequence (Attribute)
				ASN1EncodableVector v = new ASN1EncodableVector();
				v.add(new DERSequence(extensionattr));
				attributes = new DERSet(v);
			} else {
				attributes = new DERSet();
			}

			return CertTools.genPKCS10CertificationRequest(sigAlg, userDN,
					publicKey, attributes, keyPair.getPrivate(), BouncyCastleProvider.PROVIDER_NAME);
		} catch (OperatorCreationException e) {
			throw new IllegalStateException("Unable to generate CSR.", e);
		}

	}

	private String applyPrefixPostfixToCN(final String subjectDn, final String prefix, final String postfix, final int threadId, final int certId) {
		// Parse the subject DN to find CN attribute
		String[] parts = subjectDn.split(",");
		StringBuilder result = new StringBuilder();

		for (int i = 0; i < parts.length; i++) {
			String part = parts[i].trim();
			if (part.toUpperCase().startsWith("CN=")) {
				// Extract the CN value
				String cnValue = part.substring(3).trim();
				// Apply prefix and postfix
				String modifiedCN = "CN=" + prefix + "_" + cnValue + "_" + threadId + "_" + certId + (StringUtils.isEmpty(postfix) ? "" : "_" + postfix);
				result.append(modifiedCN);
			} else {
				result.append(part);
			}

			if (i < parts.length - 1) {
				result.append(",");
			}
		}

		return result.toString();
	}

	private String applyPrefixPostfixToSAN(final String subjectAltName, final String prefix, final String postfix, final int threadId, final int certId) {
		// Parse the SAN to find dnsName attributes and apply prefix/postfix
		String[] parts = subjectAltName.split(",");
		StringBuilder result = new StringBuilder();

		for (int i = 0; i < parts.length; i++) {
			String part = parts[i].trim();
			if (part.toLowerCase().startsWith("dnsname=")) {
				// Extract the dnsName value
				String dnsValue = part.substring(8).trim();
				// Apply prefix and postfix to DNS name
				String modifiedDNS = "dnsName=" + prefix + "_" + dnsValue + "_" + threadId + "_" + certId + (StringUtils.isEmpty(postfix) ? "" : "_" + postfix);
				result.append(modifiedDNS);
			} else {
				// Keep other SAN types unchanged (ipAddress, email, etc.)
				result.append(part);
			}

			if (i < parts.length - 1) {
				result.append(",");
			}
		}

		return result.toString();
	}

	private String extractCNForErrorMessage(final String subjectDn) {
		// Extract CN from subject DN for error messages
		if (StringUtils.isBlank(subjectDn)) {
			return "";
		}

		String[] parts = subjectDn.split(",");
		for (String part : parts) {
			String trimmedPart = part.trim();
			if (trimmedPart.toUpperCase().startsWith("CN=")) {
				// Extract the CN value and return in the format ", CN=value"
				return ", " + trimmedPart;
			}
		}

		// No CN found, return empty string
		return "";
	}

	/**
	 * Revokes a certificate just issued.
	 *
	 * @param counted whether the issuance was counted: the revocation is counted with it, also when the warm-up ended
	 *            in between
	 */
	private void revokeCertificate(CloseableHttpClient httpClient, X509Certificate certificate, String issuerDn, String serialNumber, boolean backdateRevocation, int threadId, int iteration, boolean counted) {
		// Build revocation URL
		StringBuilder urlBuilder = new StringBuilder(revocationUrl(issuerDn, serialNumber));

		// Only add date parameter if backdating is requested
		if (backdateRevocation) {
			// Use the certificate's notBefore date for backdated revocation
			OffsetDateTime date = certificate.getNotBefore().toInstant().atOffset(java.time.ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
			String revocationDate = encodePathSegment(date.toString());
			urlBuilder.append("&date=").append(revocationDate);
		}

		final HttpPut revokeRequest = new HttpPut(urlBuilder.toString());
		revokeRequest.setEntity(new ByteArrayEntity(EMPTY_JSON_OBJECT, ContentType.APPLICATION_JSON));

		final long requestStart = System.nanoTime();
		try {
			final RestResponse revokeResponse = send(httpClient, revokeRequest);
			int statusCode = revokeResponse.getStatusCode();
			if (statusCode != 200 && statusCode != 201) {
				recordFailure(revocationFailures, counted, "HTTP " + statusCode, failurePrefix(threadId, iteration)
						+ " - Revocation failed with code " + statusCode + ": " + revokeResponse.getBody());
			} else {
				if (counted) {
					revocationLatency.recordSince(requestStart);
					totalSuccessfulRevocations.increment();
				}
			}
		} catch (RestCallException e) {
			recordFailure(revocationFailures, counted, describeException(e),
					failurePrefix(threadId, iteration) + " - Revocation request failed: " + e.getMessage());
		}
	}

	/**
	 * Save issued certificates to file
	 */
	private void saveCertificatesToFile(List<CertificateInfo> certificates, String filename) {
		try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
			for (CertificateInfo cert : certificates) {
				writer.write(cert.toString());
				writer.newLine();
			}
			log.info("Saved " + certificates.size() + " certificate(s) to file: " + filename);
		} catch (IOException e) {
			log.error("Failed to save certificates to file " + filename + ": " + e.getMessage());
		}
	}

	/**
	 * Load certificates from file
	 */
	private List<CertificateInfo> loadCertificatesFromFile(String filename) {
		List<CertificateInfo> certificates = new ArrayList<>();
		try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
			String line;
			while ((line = reader.readLine()) != null) {
				line = line.trim();
				if (!line.isEmpty() && !line.startsWith("#")) {
					CertificateInfo cert = CertificateInfo.fromString(line);
					if (cert != null) {
						certificates.add(cert);
					} else {
						log.warn("Skipping invalid line in " + filename + ": " + line);
					}
				}
			}
			log.info("Loaded " + certificates.size() + " certificate(s) from file: " + filename);
		} catch (IOException e) {
			log.error("Failed to load certificates from file " + filename + ": " + e.getMessage());
		}
		return certificates;
	}

	/**
	 * Write issuance test results to CSV file
	 */
	private void writeIssuanceResultsToCsv(String filename, long totalCerts, long successfulIssuances, long issuanceFailures,
			long successfulRevocations, long revocationFailures, long duration, boolean includeRevocation,
			LatencyRecorder.Summary issuanceLatency, LatencyRecorder.Summary revocationLatency) throws IOException {
		try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
			// Write header
			if (includeRevocation) {
				writer.write("Test Duration (s),Total Certificates,Successful Issuances,Failed Issuances,Throughput (certs/s),Successful Revocations,Failed Revocations,Timestamp,"
						+ latencyCsvHeader("Issuance") + "," + latencyCsvHeader("Revocation"));
			} else {
				writer.write("Test Duration (s),Total Certificates,Successful Issuances,Failed Issuances,Throughput (certs/s),Timestamp,"
						+ latencyCsvHeader("Issuance"));
			}
			writer.newLine();

			// Calculate throughput
			double executionTime = duration / 1000.0;
			double throughput = executionTime > 0 ? successfulIssuances / executionTime : 0;

			// Write data row
			String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
			if (includeRevocation) {
				writer.write(String.format(Locale.ROOT, "%.2f,%d,%d,%d,%.2f,%d,%d,%s",
						executionTime, totalCerts, successfulIssuances, issuanceFailures, throughput,
						successfulRevocations, revocationFailures, timestamp) + "," + issuanceLatency.toCsv() + ","
						+ revocationLatency.toCsv());
			} else {
				writer.write(String.format(Locale.ROOT, "%.2f,%d,%d,%d,%.2f,%s",
						executionTime, totalCerts, successfulIssuances, issuanceFailures, throughput, timestamp) + ","
						+ issuanceLatency.toCsv());
			}
			writer.newLine();
		}
	}

	/**
	 * Write issuance test results to Markdown file
	 */
	private void writeIssuanceResultsToMarkdown(String filename, long totalCerts, long successfulIssuances, long issuanceFailures,
			long successfulRevocations, long revocationFailures, long duration, boolean includeRevocation,
			LatencyRecorder.Summary issuanceLatency, LatencyRecorder.Summary revocationLatency) throws IOException {
		double executionTime = duration / 1000.0;
		double throughput = executionTime > 0 ? successfulIssuances / executionTime : 0;
		String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());

		try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
			writer.write("# X509 Stress Test Results");
			writer.newLine();
			writer.newLine();
			writer.write("**Generated:** " + timestamp);
			writer.newLine();
			writer.newLine();

			// Test Configuration section
			writer.write("## Test Configuration");
			writer.newLine();
			writer.newLine();
			writer.write("| Metric | Value |");
			writer.newLine();
			writer.write("|--------|-------|");
			writer.newLine();
			writer.write(String.format("| Test Duration | %.2f seconds |", executionTime));
			writer.newLine();
			writer.newLine();

			// Issuance Metrics table
			writer.write("## Issuance Metrics");
			writer.newLine();
			writer.newLine();
			writer.write("| Metric | Value |");
			writer.newLine();
			writer.write("|--------|-------|");
			writer.newLine();
			writer.write(String.format("| Total Certificates | %,d |", totalCerts));
			writer.newLine();
			writer.write(String.format("| Successful Issuances | %,d |", successfulIssuances));
			writer.newLine();
			writer.write(String.format("| Failed Issuances | %,d |", issuanceFailures));
			writer.newLine();
			writer.write(String.format("| Throughput | %.2f certs/s |", throughput));
			writer.newLine();
			writer.newLine();
			writeLatencyMarkdown(writer, "Issuance Latency", issuanceLatency);

			// Revocation Metrics table (if revocation was performed)
			if (includeRevocation) {
				writer.write("## Revocation Metrics");
				writer.newLine();
				writer.newLine();
				writer.write("| Metric | Value |");
				writer.newLine();
				writer.write("|--------|-------|");
				writer.newLine();
				writer.write(String.format("| Successful Revocations | %,d |", successfulRevocations));
				writer.newLine();
				writer.write(String.format("| Failed Revocations | %,d |", revocationFailures));
				writer.newLine();
				writer.newLine();
				writeLatencyMarkdown(writer, "Revocation Latency", revocationLatency);
			}
		}
	}

	/**
	 * Write bulk revocation test results to CSV file
	 */
	private void writeRevocationResultsToCsv(String filename, long totalCerts, long successfulRevocations,
			long revocationFailures, long duration, LatencyRecorder.Summary revocationLatency) throws IOException {
		try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
			// Write header
			writer.write("Test Duration (s),Total Certificates,Successful Revocations,Failed Revocations,Throughput (certs/s),Timestamp,"
					+ latencyCsvHeader("Revocation"));
			writer.newLine();

			// Calculate throughput
			double executionTime = duration / 1000.0;
			double throughput = executionTime > 0 ? successfulRevocations / executionTime : 0;

			// Write data row
			String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());
			writer.write(String.format(Locale.ROOT, "%.2f,%d,%d,%d,%.2f,%s",
					executionTime, totalCerts, successfulRevocations, revocationFailures, throughput, timestamp) + ","
					+ revocationLatency.toCsv());
			writer.newLine();
		}
	}

	/**
	 * Write bulk revocation test results to Markdown file
	 */
	private void writeRevocationResultsToMarkdown(String filename, long totalCerts, long successfulRevocations,
			long revocationFailures, long duration, LatencyRecorder.Summary revocationLatency) throws IOException {
		double executionTime = duration / 1000.0;
		double throughput = executionTime > 0 ? successfulRevocations / executionTime : 0;
		String timestamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date());

		try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
			writer.write("# X509 Bulk Revocation Test Results");
			writer.newLine();
			writer.newLine();
			writer.write("**Generated:** " + timestamp);
			writer.newLine();
			writer.newLine();

			// Test Configuration section
			writer.write("## Test Configuration");
			writer.newLine();
			writer.newLine();
			writer.write("| Metric | Value |");
			writer.newLine();
			writer.write("|--------|-------|");
			writer.newLine();
			writer.write(String.format("| Test Duration | %.2f seconds |", executionTime));
			writer.newLine();
			writer.newLine();

			// Revocation Metrics table
			writer.write("## Revocation Metrics");
			writer.newLine();
			writer.newLine();
			writer.write("| Metric | Value |");
			writer.newLine();
			writer.write("|--------|-------|");
			writer.newLine();
			writer.write(String.format("| Total Certificates | %,d |", totalCerts));
			writer.newLine();
			writer.write(String.format("| Successful Revocations | %,d |", successfulRevocations));
			writer.newLine();
			writer.write(String.format("| Failed Revocations | %,d |", revocationFailures));
			writer.newLine();
			writer.write(String.format("| Throughput | %.2f certs/s |", throughput));
			writer.newLine();
			writer.newLine();
			writeLatencyMarkdown(writer, "Revocation Latency", revocationLatency);
		}
	}

	/** @return the CSV column names for a latency summary, such as "Issuance Min (ms)" */
	private static String latencyCsvHeader(final String operation) {
		return String.join(",", operation + " Min (ms)", operation + " Mean (ms)", operation + " P50 (ms)",
				operation + " P95 (ms)", operation + " P99 (ms)", operation + " Max (ms)");
	}

	/** Writes a Markdown table of a latency summary. */
	private static void writeLatencyMarkdown(final BufferedWriter writer, final String heading,
			final LatencyRecorder.Summary latency) throws IOException {
		writer.write("## " + heading + " (successful requests)");
		writer.newLine();
		writer.newLine();
		writer.write("| Percentile | Latency (ms) |");
		writer.newLine();
		writer.write("|------------|--------------|");
		writer.newLine();
		final String[][] rows = { { "Minimum", LatencyRecorder.Summary.format(latency.min()) },
				{ "Mean", LatencyRecorder.Summary.format(latency.mean()) },
				{ "P50 (Median)", LatencyRecorder.Summary.format(latency.p50()) },
				{ "P95", LatencyRecorder.Summary.format(latency.p95()) },
				{ "P99", LatencyRecorder.Summary.format(latency.p99()) },
				{ "Maximum", LatencyRecorder.Summary.format(latency.max()) } };
		for (String[] row : rows) {
			writer.write("| " + row[0] + " | " + row[1] + " |");
			writer.newLine();
		}
		writer.newLine();
	}

	/**
	 * Perform bulk revocation of certificates from file
	 */
	private CommandResult performBulkRevocation(String filename, boolean backdateRevocation, int numberOfThreads,
			String outputFormat, String outputFile, int progressInterval, boolean newConnection, int timeoutSeconds) {
		log.info("Starting bulk revocation from file: " + filename);

		// Load certificates from file
		List<CertificateInfo> certificates = loadCertificatesFromFile(filename);
		if (certificates.isEmpty()) {
			log.error("No certificates found in file: " + filename);
			return CommandResult.CLI_FAILURE;
		}

		log.info("Loaded " + certificates.size() + " certificate(s) for revocation");
		log.info("Using " + numberOfThreads + " thread(s) for parallel revocation");

		// Split certificates across threads
		int certsPerThread = (int) Math.ceil((double) certificates.size() / numberOfThreads);
		final long expectedTotalRevocations = certificates.size();
		final int workerCount = (int) Math.ceil((double) certificates.size() / certsPerThread);

		resetStatistics();
		warmupUnit = "Revocations";

		SSLContext sslContext;
		try {
			sslContext = getSslContext();
		} catch (KeyStoreException | KeyManagementException | UnrecoverableKeyException | NoSuchAlgorithmException e) {
			getLogger().error("Failed to set up TLS context: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}

		final Thread progressThread = startProgressThread(progressInterval,
				() -> String.format("%d/%d certs revoked (%d successful, %d failed)",
						totalSuccessfulRevocations.sum() + revocationFailures.getTotal(),
						countedTotal(expectedTotalRevocations), totalSuccessfulRevocations.sum(),
						revocationFailures.getTotal()),
				() -> totalSuccessfulRevocations.sum() + revocationFailures.getTotal(), "certs/s");

		log.info("\nWeapons free. Fire for effect (revocation only).");
		final ExecutorService workers = StressSupport.newWorkerPool(workerCount, "erce-stress");
		final long startNanos;
		final long endNanos;
		try (CloseableHttpClient httpClient = StressSupport.newHttpClient(sslContext, getHostnameVerifier(), workerCount, newConnection,
				timeoutSeconds)) {
			startNanos = System.nanoTime();
			startMeasuringAfterWarmup(startNanos);
			List<CompletableFuture<Void>> futures = new ArrayList<>();
			for (int threadNumber = 0; threadNumber < workerCount; threadNumber++) {
				final int startIdx = threadNumber * certsPerThread;
				final int endIdx = Math.min(startIdx + certsPerThread, certificates.size());
				final List<CertificateInfo> threadCerts = certificates.subList(startIdx, endIdx);
				final int threadId = threadNumber;

				futures.add(CompletableFuture.runAsync(() -> {
					for (int i = 0; i < threadCerts.size(); i++) {
						revokeFromFile(httpClient, threadCerts.get(i), backdateRevocation, threadId, i);
					}
				}, workers));
			}
			try {
				CompletableFuture.allOf(futures.toArray(CompletableFuture<?>[]::new)).get();
			} catch (ExecutionException e) {
				log.error("A stress test thread failed.", e.getCause());
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				log.error("Stress test interrupted.");
			}
			endNanos = System.nanoTime();
		} catch (IOException e) {
			log.error("Failed to close the HTTP client: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		} finally {
			workers.shutdownNow();
			stopProgressThread(progressThread);
		}

		log.info("Fire mission complete. Weapons hold.\n");

		revocationFailures.report("Revocation failures by kind", log::info);

		// Print statistics
		// The certificates revoked during the warm-up are not part of the results
		long totalCerts = countedTotal(certificates.size());
		long successfulRevocations = totalSuccessfulRevocations.sum();
		long duration = measuredMillis(endNanos);
		double executionTime = duration / 1000.0;
		final LatencyRecorder.Summary revocationSummary = revocationLatency.summarize();

		log.info("");
		reportWarmup(endNanos);
		log.info("Total execution time: " + executionTime + " seconds" + (warmupSeconds > 0 ? ", after the warm-up." : "."));
		if (executionTime > 0) {
			log.info("Throughput: " + String.format("%.2f", successfulRevocations / executionTime)
					+ " certificates revoked per second.");
		}
		log.info(successfulRevocations + " certificates were successfully revoked, with " +
			revocationFailures.getTotal() + " revocation failures.");
		if (successfulRevocations > 0) {
			log.info("Revocation latency of successful requests (ms):");
			revocationSummary.toReportLines().forEach(log::info);
		}

		// Write results to file if requested
		if (outputFormat.equals("csv")) {
			try {
				writeRevocationResultsToCsv(outputFile, totalCerts, successfulRevocations,
						revocationFailures.getTotal(), duration, revocationSummary);
				log.info("Results saved to " + outputFile);
			} catch (IOException e) {
				log.error("Failed to write CSV results to file: " + e.getMessage());
				return CommandResult.CLI_FAILURE;
			}
		} else if (outputFormat.equals("markdown")) {
			try {
				writeRevocationResultsToMarkdown(outputFile, totalCerts, successfulRevocations,
						revocationFailures.getTotal(), duration, revocationSummary);
				log.info("Results saved to " + outputFile);
			} catch (IOException e) {
				log.error("Failed to write Markdown results to file: " + e.getMessage());
				return CommandResult.CLI_FAILURE;
			}
		}

		// Some failures are expected in a stress test, but a run where nothing worked has failed
		if (successfulRevocations == 0) {
			log.error("No certificate was revoked.");
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * @return the revocation URL for a certificate, without the revocation date. The part up to the serial number is
	 *         built once per issuer DN.
	 */
	private String revocationUrl(final String issuerDn, final String serialNumber) {
		String prefix = revocationUrlPrefixes.get(issuerDn);
		if (prefix == null) {
			prefix = revocationUrlPrefixes.computeIfAbsent(issuerDn,
					dn -> "https://" + getHostname() + REVOKE_URL_PREFIX + encodePathSegment(dn) + "/");
		}
		return prefix + serialNumber + REVOKE_URL_SUFFIX + "?reason=" + REVOCATION_REASON;
	}

	/** Revokes one certificate listed in a --revokefile. */
	private void revokeFromFile(final CloseableHttpClient httpClient, final CertificateInfo cert,
			final boolean backdateRevocation, final int threadId, final int i) {
		// Build revocation URL
		StringBuilder urlBuilder = new StringBuilder(revocationUrl(cert.issuerDn, cert.serialNumber));

		// Add date parameter only if backdating is requested
		if (backdateRevocation) {
			// For bulk revocation, we don't have the certificate's notBefore date
			// So we'll use current time if backdating is requested (user should handle this carefully)
			OffsetDateTime date = OffsetDateTime.now().truncatedTo(ChronoUnit.SECONDS);
			String dateStr = encodePathSegment(date.toString());
			urlBuilder.append("&date=").append(dateStr);
		}

		final HttpPut request = new HttpPut(urlBuilder.toString());
		request.setEntity(new ByteArrayEntity(EMPTY_JSON_OBJECT, ContentType.APPLICATION_JSON));
		final String prefix = "Thread ID: " + threadId + ", Index: " + i + ", SN=" + cert.serialNumber;
		final long requestStart = System.nanoTime();
		try {
			final RestResponse response = send(httpClient, request);
			final boolean counted = countCompletedRequest();
			int statusCode = response.getStatusCode();
			if (statusCode != 200 && statusCode != 201) {
				recordFailure(revocationFailures, counted, "HTTP " + statusCode, prefix + " - Revocation failed with code " +
					statusCode + ": " + response.getBody());
			} else {
				if (counted) {
					revocationLatency.recordSince(requestStart);
					totalSuccessfulRevocations.increment();
				}
			}
		} catch (RestCallException e) {
			recordFailure(revocationFailures, countCompletedRequest(), describeException(e),
					prefix + " - Revocation failed with exception: " + e.getMessage());
		}
	}


}
