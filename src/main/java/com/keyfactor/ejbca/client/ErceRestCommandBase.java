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
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.LongFunction;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLPeerUnverifiedException;

import org.apache.http.HttpEntity;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpDelete;
import org.apache.http.client.methods.HttpEntityEnclosingRequestBase;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.client.methods.HttpPut;
import org.apache.http.client.methods.HttpRequestBase;
import org.apache.http.conn.ssl.DefaultHostnameVerifier;
import org.apache.http.conn.ssl.NoopHostnameVerifier;
import org.apache.http.conn.ssl.TrustAllStrategy;
import org.apache.http.conn.util.PublicSuffixMatcherLoader;
import org.apache.http.entity.ContentType;
import org.apache.http.entity.StringEntity;
import org.apache.http.entity.mime.MultipartEntityBuilder;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClientBuilder;
import org.apache.http.ssl.SSLContextBuilder;
import org.apache.http.ssl.SSLContexts;
import org.apache.http.util.EntityUtils;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.util.CertTools;

/**
 * Base class for commands that call the EJBCA REST API over mutual TLS. Adds the shared options for the client
 * authentication keystore, the hostname, and which server TLS certificates are trusted, and builds the TLS context and
 * HTTP requests from them.
 * <p>
 * New commands send requests with {@link #get(String)}, {@link #post(String, JsonElement)},
 * {@link #post(String, MultipartEntityBuilder)},
 * {@link #put(String, JsonElement)} and {@link #delete(String)}, and return {@link #reportFailure(RestResponse)} for
 * any response that is not {@link RestResponse#isSuccess()}, so that every failure gives a non-zero exit code. Commands
 * register their own options with {@link #registerMandatoryArgument(String, String, String)},
 * {@link #registerOptionalArgument(String, String, String)} and {@link #registerFlag(String, String)}, and can opt in
 * to shared options with {@link #registerJsonOutputParameter()}, {@link #registerDestinationParameter()} and
 * {@link #registerSecretParameter(String, String, String, boolean, String)}.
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
	private static final String JSON_ARG = "--json";
	private static final String DESTINATION_ARG = "--destination";

	/**
	 * Explains how {@link #writeToDestination(String, byte[])} changes file names, for the help text of commands that
	 * use it.
	 */
	protected static final String SAFE_FILE_NAME_HELP = "In the file name, every character except letters, digits, "
			+ "spaces and . , = _ + - is replaced with _, so the file is always written inside the destination directory. "
			+ "For example the issuer DN CN=Example CA,O=AT&T,C=SE gives CN=Example CA,O=AT_T,C=SE.crl.";

	/** The path of the EJBCA REST API on the server. Paths given to the request helpers are relative to this. */
	protected static final String API_ROOT = "/ejbca/ejbca-rest-api";

	private static final String PEM_BEGIN = "-----BEGIN";
	/** EJBCA answers 202 Accepted, with an approval request ID, when a request needs approval. */
	private static final int WAITING_FOR_APPROVAL = 202;

	/**
	 * A secret (password or PIN) that can be given as an argument, read from a file with file:&lt;path&gt;, or
	 * prompted for.
	 */
	private record SecretParameter(String argument, String promptArgument, boolean mandatory) {
	}

	private final List<SecretParameter> secretParameters = new ArrayList<>();
	/*
	 * Set by the opt-in register methods. Checking these rather than isParameterRegistered() leaves alone commands
	 * that register an option with the same name themselves, such as --destination in EnrollCommandBase.
	 */
	private boolean jsonOutputRegistered;
	private boolean destinationRegistered;
	private boolean jsonOutput;
	private File destinationDirectory;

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
				"INSECURE: set this flag to accept any server TLS certificate, for any hostname. Anyone on the network path can then "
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

		if (!readSecretParameters(parameters, defensiveCopy) || !readOutputParameters(parameters, defensiveCopy)) {
			return null;
		}
		return defensiveCopy;
	}

	/**
	 * Registers a mandatory option that takes an argument.
	 */
	protected void registerMandatoryArgument(final String argument, final String name, final String description) {
		registerParameter(new Parameter(argument, name, MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, description));
	}

	/**
	 * Registers an optional option that takes an argument.
	 */
	protected void registerOptionalArgument(final String argument, final String name, final String description) {
		registerParameter(new Parameter(argument, name, MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, description));
	}

	/**
	 * Registers an optional flag.
	 */
	protected void registerFlag(final String argument, final String description) {
		registerParameter(new Parameter(argument, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID, ParameterMode.FLAG,
				description));
	}

	/**
	 * Registers a secret, such as a password or PIN, as two options: <code>argument</code> takes the secret itself
	 * (or file:&lt;path&gt; to read it from the first line of a file), and the <code>promptArgument</code> flag prompts
	 * for it without echoing. At most one of them may be given. Call this from the command's initializer.
	 * <p>
	 * The command reads the secret with <code>parameters.get(argument)</code>, whichever way it was given.
	 *
	 * @param argument the option that takes the secret, for example <code>--password</code>
	 * @param promptArgument the flag that prompts for it, for example <code>-p</code>
	 * @param name a short name for the secret, used in the help text and errors, for example "Crypto token PIN"
	 * @param mandatory true if one of the two options must be given
	 * @param description what the secret is used for
	 */
	protected void registerSecretParameter(final String argument, final String promptArgument, final String name,
			final boolean mandatory, final String description) {
		// Both are optional for the parser, since either can be given. readSecretParameters() checks mandatory.
		registerParameter(new Parameter(argument, name, MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, description + (mandatory ? " Mandatory unless " + promptArgument + " is set." : "")
						+ " Use file:<path> to read it from the first line of a file."));
		registerParameter(new Parameter(promptArgument, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.PASSWORD, "Set this flag to be prompted for the " + name + "."));
		secretParameters.add(new SecretParameter(argument, promptArgument, mandatory));
	}

	/**
	 * Resolves each registered secret to its value and stores it under its argument in <code>remaining</code>.
	 *
	 * @return false if a secret was given both ways, a mandatory one is missing, or it could not be read (the error
	 *         has been logged)
	 */
	private boolean readSecretParameters(final ParameterContainer parameters, final ParameterContainer remaining) {
		for (final SecretParameter secret : secretParameters) {
			final boolean given = parameters.containsKey(secret.argument());
			final boolean prompt = parameters.containsKey(secret.promptArgument());
			if (given && prompt) {
				getLogger().error("Can't define both " + secret.argument() + " and specify a prompt ("
						+ secret.promptArgument() + ").");
				return false;
			}
			if (!given && !prompt) {
				if (secret.mandatory()) {
					getLogger().error("You must specify either " + secret.argument() + " or " + secret.promptArgument() + ".");
					return false;
				}
				continue;
			}
			final String value = given ? readPassword(parameters.get(secret.argument()))
					: parameters.get(secret.promptArgument());
			if (value == null) {
				return false;
			}
			if (value.isEmpty()) {
				getLogger().error("The value for " + secret.argument() + " can not be empty.");
				return false;
			}
			remaining.remove(secret.promptArgument());
			remaining.put(secret.argument(), value, false);
		}
		return true;
	}

	/**
	 * Registers the {@value #JSON_ARG} flag, which tells the command to print the raw JSON response instead of its
	 * readable output. Call this from the initializer of commands that support it, and check {@link #isJsonOutput()}.
	 */
	protected void registerJsonOutputParameter() {
		registerParameter(new Parameter(JSON_ARG, "", MandatoryMode.OPTIONAL, StandaloneMode.FORBID, ParameterMode.FLAG,
				"Set this flag to print the raw JSON response from EJBCA instead of the readable output."));
		jsonOutputRegistered = true;
	}

	/**
	 * Registers the {@value #DESTINATION_ARG} option for commands that write files. Call this from the command's
	 * initializer and write files with {@link #writeToDestination(String, byte[])}.
	 */
	protected void registerDestinationParameter() {
		registerParameter(new Parameter(DESTINATION_ARG, "directory", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Destination directory. Optional, present working directory will be used if left out."));
		destinationRegistered = true;
	}

	/**
	 * @return false if the destination directory is not a writable directory (the error has been logged)
	 */
	private boolean readOutputParameters(final ParameterContainer parameters, final ParameterContainer remaining) {
		if (jsonOutputRegistered) {
			jsonOutput = parameters.containsKey(JSON_ARG);
			remaining.remove(JSON_ARG);
		}
		if (destinationRegistered) {
			final String directoryName = parameters.containsKey(DESTINATION_ARG) ? parameters.get(DESTINATION_ARG)
					: System.getProperty("user.dir");
			destinationDirectory = new File(directoryName);
			if (!destinationDirectory.isDirectory() || !destinationDirectory.canWrite()) {
				getLogger().error("Directory " + directoryName + " was not a directory, or could not be written to.");
				return false;
			}
			remaining.remove(DESTINATION_ARG);
		}
		return true;
	}

	/** @return true if {@value #JSON_ARG} was given */
	protected boolean isJsonOutput() {
		return jsonOutput;
	}

	/**
	 * Writes a file to the destination directory, replacing any existing file with the same name. Characters that
	 * are not safe in a file name, including path separators, are replaced with '_', so a name taken from a DN or a
	 * server response can not write outside the destination directory.
	 *
	 * @param fileName the file name, for example a CA name with an extension
	 * @return the file that was written
	 */
	protected File writeToDestination(final String fileName, final byte[] content) throws IOException {
		if (!destinationRegistered) {
			throw new IllegalStateException("registerDestinationParameter() was not called.");
		}
		final File file = new File(destinationDirectory, toSafeFileName(fileName));
		Files.write(file.toPath(), content);
		return file;
	}

	/**
	 * Writes a file that holds a private key, such as a keystore, to the destination directory, like
	 * {@link #writeToDestination(String, byte[])}. Where the file system supports POSIX permissions, the file is created
	 * readable and writable only by its owner, so other users on the machine can not read it. An existing file with
	 * the same name is replaced only once the new content has been written, so a failed write leaves it intact.
	 *
	 * @param fileName the file name, for example a username with an extension
	 * @return the file that was written
	 */
	protected File writeSecretToDestination(final String fileName, final byte[] content) throws IOException {
		if (!destinationRegistered) {
			throw new IllegalStateException("registerDestinationParameter() was not called.");
		}
		final Path path = new File(destinationDirectory, toSafeFileName(fileName)).toPath();
		writeSecretFile(path, content);
		return path.toFile();
	}

	/**
	 * Writes a file that holds secrets to the given path, owner-only where the file system supports POSIX permissions,
	 * as {@link #writeSecretToDestination(String, byte[])} does. For commands where the user names the file itself.
	 */
	protected static void writeSecretFile(final Path path, final byte[] content) throws IOException {
		final Path directory = path.toAbsolutePath().getParent();
		// The temporary file is created with the restricted permissions, rather than changing them after the content
		// is written, and in the destination directory, so that the move below can be atomic
		final Path temporary = path.getFileSystem().supportedFileAttributeViews().contains("posix")
				? Files.createTempFile(directory, ".erce-", ".tmp",
						PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
				: Files.createTempFile(directory, ".erce-", ".tmp");
		try {
			Files.write(temporary, content);
			try {
				Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
			} catch (AtomicMoveNotSupportedException e) {
				Files.move(temporary, path, StandardCopyOption.REPLACE_EXISTING);
			}
		} finally {
			Files.deleteIfExists(temporary);
		}
	}

	/**
	 * Replaces every character except letters, digits, space and <code>.,=_-+</code> with '_', and a name made only of
	 * dots (such as "..") with underscores.
	 */
	static String toSafeFileName(final String fileName) {
		final String safe = fileName.replaceAll("[^\\p{L}\\p{N} .,=_+-]", "_");
		return safe.matches("\\.*") ? safe.replace('.', '_') : safe;
	}

	/**
	 * Encodes a value for use as one segment of a URL path, such as a CA name or DN. Every byte of the UTF-8 encoding
	 * except the RFC 3986 unreserved characters (letters, digits and <code>-._~</code>) is percent-encoded, so a space
	 * becomes <code>%20</code> and a '/' can not split the segment. This differs from {@link java.net.URLEncoder}, which
	 * does form encoding and turns a space into '+', which JAX-RS reads as a literal '+' in a path. A value of
	 * <code>.</code> or <code>..</code> is encoded in full, so it is not taken as a dot segment.
	 */
	public static String encodePathSegment(final String value) {
		// "." and ".." would be removed as dot segments, by the HTTP client or the server, and send the request to
		// another path, so they are encoded in full
		if (".".equals(value) || "..".equals(value)) {
			return value.replace(".", "%2E");
		}
		final StringBuilder encoded = new StringBuilder();
		for (final byte b : value.getBytes(StandardCharsets.UTF_8)) {
			final char c = (char) (b & 0xFF);
			if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
					|| c == '_' || c == '~') {
				encoded.append(c);
			} else {
				encoded.append('%').append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xF, 16)))
						.append(Character.toUpperCase(Character.forDigit(c & 0xF, 16)));
			}
		}
		return encoded.toString();
	}

	/**
	 * Reads the certificates from a PEM file. The file is read here rather than by
	 * {@link CertTools#getCertsFromPEM(String, Class)}, which throws an IllegalStateException when the file is missing
	 * or can not be read, for example because it is a directory.
	 *
	 * @return the certificates, at least one, or null if the file can not be read or holds no PEM certificate (the
	 *         error has been logged)
	 */
	protected List<X509Certificate> readPemCertificates(final String certificateFile) {
		final List<X509Certificate> certificates;
		try {
			final byte[] content = Files.readAllBytes(Path.of(certificateFile));
			certificates = CertTools.getCertsFromPEM(new ByteArrayInputStream(content), X509Certificate.class);
		} catch (NoSuchFileException e) {
			getLogger().error("Certificate file " + certificateFile + " was not found.");
			return null;
		} catch (IOException e) {
			getLogger().error("Certificate file " + certificateFile + " can not be read: " + e.getMessage());
			return null;
		} catch (CertificateParsingException e) {
			getLogger().error("Certificate file " + certificateFile + " does not contain a PEM certificate.");
			return null;
		}
		if (certificates.isEmpty()) {
			getLogger().error("Certificate file " + certificateFile + " does not contain a PEM certificate.");
			return null;
		}
		return certificates;
	}

	/**
	 * Reads a text file, such as a PEM encoded request or public key.
	 *
	 * @return the content, or null if the file can not be read or is empty (the error has been logged)
	 */
	protected String readTextFile(final String fileName) {
		final String content;
		try {
			content = Files.readString(Path.of(fileName), StandardCharsets.UTF_8);
		} catch (NoSuchFileException e) {
			getLogger().error("File " + fileName + " was not found.");
			return null;
		} catch (IOException e) {
			getLogger().error("File " + fileName + " can not be read: " + e.getMessage());
			return null;
		} catch (InvalidPathException e) {
			getLogger().error("File " + fileName + " is not a valid path: " + e.getMessage());
			return null;
		}
		if (content.isBlank()) {
			getLogger().error("File " + fileName + " is empty.");
			return null;
		}
		return content;
	}

	/**
	 * Sends a GET request.
	 *
	 * @param path the path relative to {@value #API_ROOT}, for example "/v1/ca/" + encodePathSegment(name) +
	 *        "/status". Encode path segments with {@link #encodePathSegment(String)}.
	 * @return the response, whatever its status code
	 * @throws RestCallException if the request could not be made (the error has not been logged)
	 */
	protected RestResponse get(final String path) throws RestCallException {
		return send(new HttpGet(toUrl(path)));
	}

	/**
	 * Sends a POST request.
	 *
	 * @param path see {@link #get(String)}
	 * @param body the JSON body, or null to send none
	 * @see #get(String)
	 */
	protected RestResponse post(final String path, final JsonElement body) throws RestCallException {
		return send(withBody(new HttpPost(toUrl(path)), body));
	}

	/**
	 * Sends a POST request with a <code>multipart/form-data</code> body, for endpoints that take file uploads.
	 *
	 * @param path see {@link #get(String)}
	 * @param form the form parts. The builder sets the Content-Type header, including the boundary.
	 * @see #get(String)
	 */
	protected RestResponse post(final String path, final MultipartEntityBuilder form) throws RestCallException {
		final HttpPost request = new HttpPost(toUrl(path));
		request.setEntity(form.build());
		return send(request);
	}

	/**
	 * Sends a PUT request.
	 *
	 * @param path see {@link #get(String)}
	 * @param body the JSON body, or null to send none
	 * @see #get(String)
	 */
	protected RestResponse put(final String path, final JsonElement body) throws RestCallException {
		return send(withBody(new HttpPut(toUrl(path)), body));
	}

	/**
	 * Sends a DELETE request.
	 *
	 * @see #get(String)
	 */
	protected RestResponse delete(final String path) throws RestCallException {
		return send(new HttpDelete(toUrl(path)));
	}

	/**
	 * @return true if EJBCA answered that the request needs approval: 202 Accepted, with the approval request ID. A 202
	 *         is a 2xx, so check this before {@link RestResponse#isSuccess()}.
	 */
	protected static boolean isWaitingForApproval(final RestResponse response) {
		return response.getStatusCode() == WAITING_FOR_APPROVAL;
	}

	/**
	 * Logs that a request is waiting for approval, with the approval request ID and what to do once it is approved.
	 * Nothing was done yet, so this is a functional failure: a script must not carry on as if the request succeeded.
	 *
	 * @param nextStep what to do once the request is approved, given the approval request ID
	 * @return {@link CommandResult#FUNCTIONAL_FAILURE}
	 */
	protected CommandResult reportWaitingForApproval(final RestResponse response, final LongFunction<String> nextStep) {
		String message = null;
		Long requestId = null;
		try {
			final JsonObject json = response.getBodyAsJsonObject();
			message = JsonUtil.getString(json, "info_message");
			requestId = JsonUtil.getLong(json, "request_id");
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | NumberFormatException e) {
			// Reported below without the details
		}
		getLogger().error("The request is waiting for approval" + (message == null ? "." : ": " + message));
		if (requestId != null) {
			getLogger().error("Approval request ID: " + requestId + ". " + nextStep.apply(requestId));
		}
		return CommandResult.FUNCTIONAL_FAILURE;
	}

	/**
	 * Logs why a request failed, with EJBCA's error message if there is one.
	 *
	 * @return {@link CommandResult#FUNCTIONAL_FAILURE}, so a command can <code>return reportFailure(response)</code>
	 */
	protected CommandResult reportFailure(final RestResponse response) {
		getLogger().error("EJBCA returned HTTP status " + response.getStatusCode() + ": " + response.getErrorMessage());
		return CommandResult.FUNCTIONAL_FAILURE;
	}

	private String toUrl(final String path) {
		if (!path.startsWith("/")) {
			throw new IllegalArgumentException("The path must start with '/': " + path);
		}
		return "https://" + hostname + API_ROOT + path;
	}

	private static HttpRequestBase withBody(final HttpEntityEnclosingRequestBase request, final JsonElement body) {
		if (body != null) {
			request.setEntity(new StringEntity(body.toString(), ContentType.APPLICATION_JSON));
		}
		return request;
	}

	/**
	 * Sends a request and reads the whole response as bytes, closing the connection before returning. No Accept
	 * header is sent, so endpoints that produce binary content (application/octet-stream, application/zip) work as
	 * well as the JSON ones.
	 */
	private RestResponse send(final HttpRequestBase request) throws RestCallException {
		final SSLContext sslContext;
		try {
			sslContext = getSslContext();
		} catch (GeneralSecurityException e) {
			throw new RestCallException("Could not perform the request to " + hostname + ": " + e.getMessage(), e);
		}
		try (CloseableHttpClient httpClient = HttpClientBuilder.create().setSSLContext(sslContext)
				.setSSLHostnameVerifier(getHostnameVerifier()).build()) {
			return send(httpClient, request);
		} catch (IOException e) {
			throw new RestCallException("Could not perform the request to " + hostname + ": " + e.getMessage(), e);
		}
	}

	/**
	 * Sends a request with an HTTP client that the caller keeps, for commands that send many requests, such as the
	 * stress tests: the client can then reuse connections across requests and threads. The client must use a TLS
	 * context from {@link #getSslContext()} and the hostname verifier from {@link #getHostnameVerifier()}. Other commands use {@link #get(String)},
	 * {@link #post(String, JsonElement)} and the like.
	 *
	 * @param request a request with a complete URL
	 * @return the response, whatever its status code; its body has been read, so the connection can be reused
	 * @throws RestCallException if the request could not be made (the error has not been logged)
	 */
	protected RestResponse send(final CloseableHttpClient httpClient, final HttpRequestBase request)
			throws RestCallException {
		try (CloseableHttpResponse response = httpClient.execute(request)) {
			final HttpEntity entity = response.getEntity();
			final byte[] body = entity == null ? null : EntityUtils.toByteArray(entity);
			return new RestResponse(response.getStatusLine().getStatusCode(), body);
		} catch (SSLException e) {
			throw new RestCallException(describeTlsFailure(e), e);
		} catch (IOException e) {
			throw new RestCallException("Could not perform the request to " + hostname + ": " + e.getMessage(), e);
		}
	}

	/** Explains a failed TLS connection, with a hint about the option that most likely fixes it. */
	private String describeTlsFailure(final SSLException e) {
		if (e instanceof SSLPeerUnverifiedException) {
			return "TLS connection to " + hostname + " failed: " + e.getMessage() + ". " + HOSTNAME_ARG
					+ " must match a name in the server's TLS certificate.";
		}
		return "TLS connection to " + hostname + " failed: " + e.getMessage()
				+ ". If the server's TLS certificate is not trusted, use " + TRUSTSTORE_FILE_ARG + " or "
				+ TRUST_AUTHENTICATION_KEYSTORE_CHAIN_ARG + " to trust its issuing CA, or " + INSECURE_ARG
				+ " (insecure, only for testing).";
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
			getLogger().warn("WARNING: " + INSECURE_ARG + " is set. The server's TLS certificate and hostname are NOT verified, so "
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

	/**
	 * Returns the verifier that checks that the server's TLS certificate is for {@link #getHostname()}. With
	 * {@value #INSECURE_ARG} any hostname is accepted: once any certificate is trusted, checking its name protects
	 * nothing, and skipping it allows connecting through a tunnel or by IP address.
	 */
	protected HostnameVerifier getHostnameVerifier() {
		if (insecure) {
			return NoopHostnameVerifier.INSTANCE;
		}
		return new DefaultHostnameVerifier(PublicSuffixMatcherLoader.getDefault());
	}
}
