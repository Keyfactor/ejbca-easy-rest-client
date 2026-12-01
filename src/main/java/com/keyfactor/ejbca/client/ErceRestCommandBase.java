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
package com.keyfactor.ejbca.client;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLPeerUnverifiedException;

import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.http.conn.ssl.TrustAllStrategy;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.ssl.SSLContextBuilder;
import org.apache.http.ssl.SSLContexts;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

/**
 * Base class for commands that call the EJBCA REST API over mutual TLS. Adds the shared options for the client
 * authentication keystore, the hostname, and which server TLS certificates are trusted, and builds the TLS context and
 * HTTP requests from them.
 */
public abstract class ErceRestCommandBase extends ErceCommandBase {

	private static final String AUTHENTICATION_KEYSTORE_FILE_ARGS = "--authkeystore";
	private static final String AUTHENTICATION_KEYSTORE_PASS_ARGS = "--authkeystorepass";
	private static final String AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT = "-akp";
	private static final String HOSTNAME_ARG = "--hostname";
	private static final String TRUSTSTORE_FILE_ARG = "--truststore";
	private static final String TRUSTSTORE_PASS_ARG = "--truststorepass";
	private static final String TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG = "--trust-authkeystore-chain";
	private static final String INSECURE_ARG = "--insecure";

	private static final String PEM_BEGIN = "-----BEGIN";

	private KeyStore authenticationKeystore;
	private String keystorePassword;
	private String hostname;
	/**
	 * Certificates trusted for the server's TLS certificate, or null to use the JVM's default trust store.
	 */
	private KeyStore serverTrustStore;
	/** If true, any server certificate chain is accepted. */
	private boolean insecure;

	{
		registerAuthenticationParameters();
		registerServerTlsParameters();
	}

	private void registerAuthenticationParameters() {
		registerParameter(new Parameter(AUTHENTICATION_KEYSTORE_FILE_ARGS, "Authentication Keystore",
				MandatoryMode.MANDATORY, StandaloneMode.FORBID, ParameterMode.ARGUMENT,
				"Complete path to a keystore used to authenticate"));
		registerParameter(new Parameter(AUTHENTICATION_KEYSTORE_PASS_ARGS, "Keystore Password", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT, "Authentication Keystore Password"));
		registerParameter(new Parameter(AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT, "", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.PASSWORD,
				"Set this flag to be prompted for the Authentication Keystore password"));

		registerParameter(new Parameter(HOSTNAME_ARG, "hostname:port", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Hostname and port, i.e localhost:8443"));
	}

	private void registerServerTlsParameters() {
		registerParameter(new Parameter(TRUSTSTORE_FILE_ARG, "Truststore", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Complete path to a truststore (PKCS#12, JKS or a PEM file with one or more certificates) containing the CA "
						+ "certificates trusted to issue the server's TLS certificate. If neither this nor "
						+ TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG + " is set, the JVM's default trust store is used."));
		registerParameter(new Parameter(TRUSTSTORE_PASS_ARG, "Truststore Password", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.ARGUMENT,
				"Truststore password, if the truststore needs one. Use file:<path> to read it from the first line of a file."));
		registerParameter(new Parameter(TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG, "", MandatoryMode.OPTIONAL,
				StandaloneMode.FORBID, ParameterMode.FLAG,
				"Set this flag to trust the CA certificates in the authentication keystore (for example the ManagementCA "
						+ "in an EJBCA admin keystore) to issue the server's TLS certificate. Can be combined with "
						+ TRUSTSTORE_FILE_ARG + "."));
		registerParameter(new Parameter(INSECURE_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.FLAG,
				"INSECURE: set this flag to accept any server TLS certificate. Anyone on the network path can then "
						+ "read and change the traffic. Only for testing. Can not be combined with " + TRUSTSTORE_FILE_ARG
						+ " or " + TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG + "."));
	}

	/**
	 * Strips the shared parameters (authentication keystore, hostname and server TLS options) and records them as
	 * local members before passing the rest on.
	 */
	@Override
	protected ParameterContainer stripSharedParameters(final ParameterContainer parameters) {
		final ParameterContainer defensiveCopy = super.stripSharedParameters(parameters);
		// Exactly one of the password options must be given
		final boolean keystorePasswordSet = parameters.containsKey(AUTHENTICATION_KEYSTORE_PASS_ARGS);
		final boolean keystorePasswordPrompt = parameters.containsKey(AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT);
		if (!keystorePasswordPrompt && !keystorePasswordSet) {
			getLogger().error("You must specify either " + AUTHENTICATION_KEYSTORE_PASS_ARGS + " or "
				+ AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT + ".");
			return null;
		}
		if (keystorePasswordPrompt && keystorePasswordSet) {
			getLogger().error("Can't define both " + AUTHENTICATION_KEYSTORE_PASS_ARGS + " and specify a prompt ("
					+ AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT + ")");
			return null;
		}

		final String keystoreFileName = parameters.get(AUTHENTICATION_KEYSTORE_FILE_ARGS);
		if (keystoreFileName != null) {
			defensiveCopy.remove(AUTHENTICATION_KEYSTORE_FILE_ARGS);
		}

		if (parameters.containsKey(AUTHENTICATION_KEYSTORE_PASS_ARGS)) {
			keystorePassword = readPassword(parameters.get(AUTHENTICATION_KEYSTORE_PASS_ARGS));
			defensiveCopy.remove(AUTHENTICATION_KEYSTORE_PASS_ARGS);
			if (keystorePassword == null) {
				return null;
			}
		} else if (parameters.containsKey(AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT)) {
			keystorePassword = parameters.get(AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT);
			defensiveCopy.remove(AUTHENTICATION_KEYSTORE_PASS_ARGS_PROMPT_PROMPT);
		}

		try {
            assert keystoreFileName != null;
            try (InputStream keyStoreStream = new FileInputStream(keystoreFileName)) {
                authenticationKeystore = KeyStore.getInstance("PKCS12");
                authenticationKeystore.load(keyStoreStream, keystorePassword.toCharArray());
            }
        } catch (IOException | KeyStoreException | NoSuchAlgorithmException | CertificateException e) {
			getLogger().error(
					"Client certificate keystore can not be loaded : " + keystoreFileName + ". " + e.getMessage());
			return null;
		}

		hostname = parameters.get(HOSTNAME_ARG);
		if (hostname != null) {
			defensiveCopy.remove(HOSTNAME_ARG);
		}

		if (!readServerTrustParameters(parameters)) {
			return null;
		}
		defensiveCopy.remove(TRUSTSTORE_FILE_ARG);
		defensiveCopy.remove(TRUSTSTORE_PASS_ARG);
		defensiveCopy.remove(TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG);
		defensiveCopy.remove(INSECURE_ARG);
		return defensiveCopy;
	}

	/**
	 * Returns the password itself, or, for a value of the form file:&lt;path&gt;, the trimmed first line of that file.
	 *
	 * @return the password, or null if the password file could not be read or is empty (the error has been logged)
	 */
	private String readPassword(final String value) {
		if (!value.startsWith("file:") || (value.length() <= 5)) {
			return value;
		}
		final String fileName = value.substring(5);
		// Read the password file and just take the first line as being the password
		try (BufferedReader br = new BufferedReader(new FileReader(fileName))) {
			String password = br.readLine();
			if (password != null) {
				// Trim it, it's so easy for people to include spaces after a line, and a
				// password should never end with a space
				password = password.trim();
			}
			if ((password == null) || (password.isEmpty())) {
				getLogger().error("File '" + fileName + "' does not contain any lines.");
				return null;
			}
			return password;
		} catch (IOException e) {
			getLogger().error("File '" + fileName + "' can not be read: " + e.getMessage());
			return null;
		}
	}

	/**
	 * Decides which certificates are trusted for the server's TLS certificate.
	 *
	 * @return false if the parameters are invalid or a truststore could not be read (the error has been logged)
	 */
	private boolean readServerTrustParameters(final ParameterContainer parameters) {
		final String truststoreFileName = parameters.get(TRUSTSTORE_FILE_ARG);
		final boolean trustAuthenticationKeystoreChain = parameters.containsKey(TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG);
		insecure = parameters.containsKey(INSECURE_ARG);
		serverTrustStore = null;

		if (insecure) {
			if (truststoreFileName != null || trustAuthenticationKeystoreChain) {
				getLogger().error(INSECURE_ARG + " can not be combined with " + TRUSTSTORE_FILE_ARG + " or "
						+ TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG + ".");
				return false;
			}
			getLogger().warn("WARNING: " + INSECURE_ARG + " is set. The server's TLS certificate is NOT verified, so "
					+ "anyone on the network path can read and change the traffic to and from " + hostname + ".");
			return true;
		}
		if (truststoreFileName == null && parameters.containsKey(TRUSTSTORE_PASS_ARG)) {
			getLogger().error(TRUSTSTORE_PASS_ARG + " requires " + TRUSTSTORE_FILE_ARG + ".");
			return false;
		}
		if (truststoreFileName == null && !trustAuthenticationKeystoreChain) {
			// The JVM's default trust store is used
			return true;
		}

		final List<Certificate> trustedCertificates = new ArrayList<>();
		if (truststoreFileName != null) {
			char[] truststorePassword = null;
			if (parameters.containsKey(TRUSTSTORE_PASS_ARG)) {
				final String password = readPassword(parameters.get(TRUSTSTORE_PASS_ARG));
				if (password == null) {
					return false;
				}
				truststorePassword = password.toCharArray();
			}
			try {
				trustedCertificates.addAll(readTruststore(new File(truststoreFileName), truststorePassword));
			} catch (IOException | GeneralSecurityException e) {
				getLogger().error("Truststore can not be loaded: " + truststoreFileName + ". " + e.getMessage());
				return false;
			}
			if (trustedCertificates.isEmpty()) {
				getLogger().error("Truststore " + truststoreFileName + " does not contain any certificates.");
				return false;
			}
		}
		if (trustAuthenticationKeystoreChain) {
			final List<Certificate> caCertificates;
			try {
				caCertificates = getCaCertificates(authenticationKeystore);
			} catch (KeyStoreException e) {
				getLogger().error("Can not read the CA certificates in the authentication keystore. " + e.getMessage());
				return false;
			}
			if (caCertificates.isEmpty()) {
				getLogger().error(TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG
						+ " is set, but the authentication keystore does not contain any CA certificates.");
				return false;
			}
			trustedCertificates.addAll(caCertificates);
		}

		try {
			serverTrustStore = KeyStore.getInstance("PKCS12");
			serverTrustStore.load(null, null);
			int index = 0;
			for (final Certificate certificate : trustedCertificates) {
				serverTrustStore.setCertificateEntry("trusted-" + index++, certificate);
			}
		} catch (IOException | KeyStoreException | NoSuchAlgorithmException | CertificateException e) {
			getLogger().error("Can not create the TLS truststore. " + e.getMessage());
			return false;
		}
		return true;
	}

	/**
	 * Reads the certificates from a PEM file (one or more certificates) or from the certificate entries of a PKCS#12
	 * or JKS keystore.
	 */
	static List<Certificate> readTruststore(final File file, final char[] password)
			throws IOException, GeneralSecurityException {
		final byte[] content = Files.readAllBytes(file.toPath());
		if (new String(content, StandardCharsets.US_ASCII).trim().startsWith(PEM_BEGIN)) {
			return new ArrayList<>(
					CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(content)));
		}
		final KeyStore keyStore = KeyStore.getInstance(file, password);
		final List<Certificate> certificates = new ArrayList<>();
		for (final String alias : Collections.list(keyStore.aliases())) {
			if (keyStore.isCertificateEntry(alias)) {
				certificates.add(keyStore.getCertificate(alias));
			}
		}
		return certificates;
	}

	/**
	 * Returns the CA certificates in a keystore: the trusted certificate entries, and every certificate above the
	 * leaf in each key entry's chain. The leaf (the client's own certificate) is not included.
	 */
	static List<Certificate> getCaCertificates(final KeyStore keyStore) throws KeyStoreException {
		final List<Certificate> certificates = new ArrayList<>();
		for (final String alias : Collections.list(keyStore.aliases())) {
			if (keyStore.isCertificateEntry(alias)) {
				certificates.add(keyStore.getCertificate(alias));
			} else if (keyStore.isKeyEntry(alias)) {
				final Certificate[] chain = keyStore.getCertificateChain(alias);
				if (chain != null) {
                    certificates.addAll(Arrays.asList(chain).subList(1, chain.length));
				}
			}
		}
		return certificates;
	}

	protected String getHostname() {
		return hostname;
	}

	/**
	 * Builds the TLS context: the authentication keystore is used as the client certificate, and the server's
	 * certificate is verified against the truststore chosen by the shared parameters (the JVM's default trust store
	 * if none was given). With {@value #INSECURE_ARG}, any server certificate is accepted.
	 */
	protected SSLContext getSslContext()
			throws KeyManagementException, UnrecoverableKeyException, NoSuchAlgorithmException, KeyStoreException {
		final SSLContextBuilder builder = SSLContexts.custom().loadKeyMaterial(authenticationKeystore,
				keystorePassword.toCharArray());
		if (insecure) {
			builder.loadTrustMaterial(authenticationKeystore, new TrustAllStrategy());
		} else if (serverTrustStore != null) {
			builder.loadTrustMaterial(serverTrustStore, null);
		}
		// With no trust material loaded, the JVM's default trust store is used
		return builder.build();
	}

	protected CloseableHttpResponse performRESTAPIRequest(final SSLContext sslContext, HttpRequestBase request)
			throws IOException, KeyManagementException, UnrecoverableKeyException, NoSuchAlgorithmException,
			KeyStoreException {
		request.setHeader("Content-Type", "application/json");
		final HttpClientBuilder builder = HttpClientBuilder.create();
		// sslContext should be pre-created because it takes something like 25ms to
		// create, and it's the same for every call (and thread for that matter)
		final CloseableHttpClient httpClient = builder.setSSLContext(sslContext).build();
		try {
			return httpClient.execute(request);
		} catch (SSLPeerUnverifiedException e) {
			getLogger().error("TLS connection to " + hostname + " failed: " + e.getMessage() + ". " + HOSTNAME_ARG
					+ " must match a name in the server's TLS certificate.");
			throw e;
		} catch (SSLException e) {
			getLogger().error("TLS connection to " + hostname + " failed: " + e.getMessage()
					+ ". If the server's TLS certificate is not trusted, use " + TRUSTSTORE_FILE_ARG + " or "
					+ TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG + " to trust its issuing CA, or " + INSECURE_ARG
					+ " (insecure, only for testing).");
			throw e;
		}
	}
}
