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
package com.keyfactor.ejbca.client.certificate;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

import org.apache.commons.lang3.StringUtils;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.ErceRestCommandBase;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestResponse;
import com.keyfactor.util.CertTools;

/**
 * Base class for the commands under <code>certificate</code>, which call the v1 and v2 certificate REST resources.
 * Holds the options the commands share, and writes the certificates and keystores that enrollment returns.
 */
public abstract class CertificateCommandBase extends ErceRestCommandBase {

	/** Path of the v1 certificate resource, relative to the REST API root. */
	protected static final String V1_PATH = "/v1/certificate";
	/** Path of the v2 certificate resource, relative to the REST API root. */
	protected static final String V2_PATH = "/v2/certificate";

	protected static final String ISSUER_ARG = "--issuer";
	protected static final String SERIAL_NUMBER_ARG = "--serialnumber";
	protected static final String CERTIFICATE_ARG = "--certificate";
	protected static final String USERNAME_ARG = "--username";
	protected static final String PASSWORD_ARG = "--password";
	protected static final String PASSWORD_PROMPT_ARG = "-p";
	protected static final String CA_ARG = "--ca";
	protected static final String CERTIFICATE_PROFILE_ARG = "--certificateprofile";
	protected static final String END_ENTITY_PROFILE_ARG = "--endentityprofile";
	protected static final String INCLUDE_CHAIN_ARG = "--includechain";
	protected static final String REQUEST_FILE_ARG = "--requestfile";
	protected static final String REQUEST_TYPE_ARG = "--requesttype";
	protected static final String KEY_ALGORITHM_ARG = "--keyalg";
	protected static final String KEY_SPECIFICATION_ARG = "--keyspec";

	/** The certificate request type sent when {@value #REQUEST_TYPE_ARG} is left out. */
	protected static final String DEFAULT_REQUEST_TYPE = "PKCS10";

	private static final String MAIN_COMMAND = "certificate";
	/** EJBCA answers 202 Accepted, with an approval request ID, when a request needs approval. */
	private static final int WAITING_FOR_APPROVAL = 202;

	/** A certificate identified by its issuer DN and hex serial number, as in the REST API paths. */
	protected record CertificateId(String issuerDn, String serialNumber) {
	}

	@Override
	public String getMainCommand() {
		return MAIN_COMMAND;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAIN_COMMAND };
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
	 * Registers {@value #ISSUER_ARG} and {@value #SERIAL_NUMBER_ARG}, or {@value #CERTIFICATE_ARG}, to choose a
	 * certificate. Read them with {@link #readCertificateId(ParameterContainer)}.
	 */
	protected void registerCertificateIdParameters() {
		registerOptionalArgument(ISSUER_ARG, "Issuer DN",
				"Subject DN of the issuing CA. Must be given with " + SERIAL_NUMBER_ARG + ", unless " + CERTIFICATE_ARG
						+ " is used.");
		registerOptionalArgument(SERIAL_NUMBER_ARG, "Serial number in hex",
				"Serial number of the certificate in hex, without a prefix. Must be given with " + ISSUER_ARG
						+ ", unless " + CERTIFICATE_ARG + " is used.");
		registerOptionalArgument(CERTIFICATE_ARG, "filename",
				"A PEM file with the certificate. The issuer DN and serial number are read from it. Either this or "
						+ ISSUER_ARG + " and " + SERIAL_NUMBER_ARG + " must be given.");
	}

	/**
	 * Reads the certificate chosen with the options from {@link #registerCertificateIdParameters()}.
	 *
	 * @return the certificate, or null if the options are invalid or the certificate file can not be read (the error
	 *         has been logged)
	 */
	protected CertificateId readCertificateId(final ParameterContainer parameters) {
		final String issuerDn = parameters.get(ISSUER_ARG);
		final String serialNumber = parameters.get(SERIAL_NUMBER_ARG);
		final String certificateFile = parameters.get(CERTIFICATE_ARG);
		final boolean byIssuerAndSerialNumber = !StringUtils.isBlank(issuerDn) || !StringUtils.isBlank(serialNumber);
		if (byIssuerAndSerialNumber == !StringUtils.isBlank(certificateFile)) {
			getLogger().error("Give either " + ISSUER_ARG + " and " + SERIAL_NUMBER_ARG + ", or " + CERTIFICATE_ARG + ".");
			return null;
		}
		if (byIssuerAndSerialNumber) {
			if (StringUtils.isBlank(issuerDn) || StringUtils.isBlank(serialNumber)) {
				getLogger().error(ISSUER_ARG + " and " + SERIAL_NUMBER_ARG + " must be given together.");
				return null;
			}
			return new CertificateId(issuerDn, serialNumber);
		}
		final List<X509Certificate> certificates = readPemCertificates(certificateFile);
		if (certificates == null) {
			return null;
		}
		// If it's a chain, the first certificate is the one that is meant
		return new CertificateId(CertTools.getIssuerDN(certificates.get(0)),
				CertTools.getSerialNumberAsString(certificates.get(0)));
	}

	/**
	 * Reads the certificates from a PEM file. The file is opened here rather than by
	 * {@link CertTools#getCertsFromPEM(String, Class)}, which throws an IllegalStateException for a missing file.
	 *
	 * @return the certificates, at least one, or null if the file can not be read or holds no PEM certificate (the
	 *         error has been logged)
	 */
	protected List<X509Certificate> readPemCertificates(final String certificateFile) {
		final List<X509Certificate> certificates;
		try (InputStream in = Files.newInputStream(Path.of(certificateFile))) {
			certificates = CertTools.getCertsFromPEM(in, X509Certificate.class);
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
	 * Builds the path of an operation on one certificate, such as
	 * <code>/v1/certificate/{issuer_dn}/{certificate_serial_number}/revocationstatus</code>.
	 */
	protected static String toCertificatePath(final String resourcePath, final CertificateId certificate,
			final String operation) {
		return resourcePath + "/" + encodePathSegment(certificate.issuerDn()) + "/"
				+ encodePathSegment(certificate.serialNumber()) + "/" + operation;
	}

	/**
	 * Registers {@value #PASSWORD_ARG} and the {@value #PASSWORD_PROMPT_ARG} prompt flag for the end entity's
	 * enrollment password. One of them must be given.
	 */
	protected void registerEndEntityPasswordParameter(final String description) {
		registerSecretParameter(PASSWORD_ARG, PASSWORD_PROMPT_ARG, "End entity password", true, description);
	}

	/**
	 * Registers {@value #REQUEST_FILE_ARG} and {@value #REQUEST_TYPE_ARG}, for commands that send a certificate request.
	 */
	protected void registerCertificateRequestParameters() {
		registerMandatoryArgument(REQUEST_FILE_ARG, "filename",
				"File with the certificate request, PEM or base64 encoded, for example a PKCS#10 CSR.");
		registerOptionalArgument(REQUEST_TYPE_ARG, "type",
				"Type of the certificate request, one of PUBLICKEY, PKCS10, CRMF, SPKAC or CVC. Default: "
						+ DEFAULT_REQUEST_TYPE);
	}

	/**
	 * @return the value of {@value #REQUEST_TYPE_ARG}, or {@value #DEFAULT_REQUEST_TYPE} if it was left out
	 */
	protected static String getRequestType(final ParameterContainer parameters) {
		final String requestType = parameters.get(REQUEST_TYPE_ARG);
		return StringUtils.isBlank(requestType) ? DEFAULT_REQUEST_TYPE : requestType;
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
		}
		if (content.isBlank()) {
			getLogger().error("File " + fileName + " is empty.");
			return null;
		}
		return content;
	}

	/**
	 * Adds a string member to a JSON request, unless the value is blank, so that optional options that were left out
	 * are not sent.
	 */
	protected static void addIfNotBlank(final JsonObject json, final String memberName, final String value) {
		if (!StringUtils.isBlank(value)) {
			json.addProperty(memberName, value);
		}
	}

	/**
	 * Writes the certificate or keystore from an enrollment response, and the CA chain if there is one, to the
	 * destination directory. The file extension follows the response format: a DER certificate is written as
	 * <code>&lt;name&gt;.pem</code>, PKCS#7 as <code>.p7b</code>, and keystores as <code>.p12</code>, <code>.jks</code>
	 * or <code>.bcfks</code>. Files with a private key are only readable by their owner. The chain is written to
	 * <code>&lt;name&gt;-chain.pem</code> (or <code>-chain.p7b</code>).
	 *
	 * @param response a successful response with a certificate, as returned by the enrollment endpoints
	 * @param fileName the file name without extension, for example the username
	 * @return {@link CommandResult#SUCCESS}, or {@link CommandResult#FUNCTIONAL_FAILURE} if the request is waiting
	 *         for approval, or the response can not be read or a file can not be written (the error has been logged)
	 */
	protected CommandResult writeEnrollmentResponse(final RestResponse response, final String fileName) {
		if (isWaitingForApproval(response)) {
			return reportWaitingForApproval(response);
		}
		try {
			final JsonObject json = response.getBodyAsJsonObject();
			final String encoded = JsonUtil.getString(json, "certificate");
			if (encoded == null) {
				getLogger().error("The response from EJBCA does not contain a certificate.");
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			final String responseFormat = JsonUtil.getString(json, "response_format");
			final String format = responseFormat == null ? "DER" : responseFormat.toUpperCase(Locale.ROOT);
			final File file = writeIssued(format, Base64.getDecoder().decode(encoded), fileName);
			if (file == null) {
				return CommandResult.FUNCTIONAL_FAILURE;
			}
			getLogger().info("Certificate with serial number " + JsonUtil.getString(json, "serial_number")
					+ " was issued. " + describeFormat(format) + " written to file '" + file + "'.");
			final List<byte[]> chain = getEncodedList(json, "certificate_chain");
			if (!chain.isEmpty()) {
				final File chainFile = writeChain(format, chain, fileName);
				getLogger().info("CA certificate chain written to file '" + chainFile + "'.");
			}
			return CommandResult.SUCCESS;
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException | IllegalArgumentException
				| ClassCastException | CertificateParsingException | CertificateEncodingException e) {
			getLogger().error("Could not read the response from EJBCA: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		} catch (IOException e) {
			getLogger().error("Could not write to the destination directory: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
	}

	/**
	 * @return true if EJBCA answered that the request needs approval: 202 Accepted, with the approval request ID
	 */
	protected static boolean isWaitingForApproval(final RestResponse response) {
		return response.getStatusCode() == WAITING_FOR_APPROVAL;
	}

	/**
	 * Logs that a request is waiting for approval, with the approval request ID and how to finalize it. Nothing was
	 * issued, so this is a functional failure: a script must not carry on as if it got a certificate.
	 *
	 * @return {@link CommandResult#FUNCTIONAL_FAILURE}
	 */
	protected CommandResult reportWaitingForApproval(final RestResponse response) {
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
			getLogger().error("Approval request ID: " + requestId + ". When it has been approved, run 'certificate "
					+ "finalize --requestid " + requestId + "' to get the certificate or keystore.");
		}
		return CommandResult.FUNCTIONAL_FAILURE;
	}

	/**
	 * Writes the issued certificate or keystore in the given response format.
	 *
	 * @return the file, or null if the format is unknown (the error has been logged)
	 */
	private File writeIssued(final String format, final byte[] content, final String fileName)
			throws IOException, CertificateParsingException, CertificateEncodingException {
		switch (format) {
		case "DER": {
			final Certificate certificate = CertTools.getCertfromByteArray(content, Certificate.class);
			if (certificate instanceof X509Certificate) {
				return writeToDestination(fileName + ".pem",
						CertTools.getPemFromCertificate(certificate).getBytes(StandardCharsets.US_ASCII));
			}
			// A CVC certificate has no PEM form
			return writeToDestination(fileName + ".cvcert", content);
		}
		case "PKCS7":
			// EJBCA sends PKCS#7 already PEM encoded
			return writeToDestination(fileName + ".p7b", content);
		case "PEM":
			// A PEM keystore holds the private key as well as the certificate
			if (new String(content, StandardCharsets.US_ASCII).contains("PRIVATE KEY")) {
				return writeSecretToDestination(fileName + ".pem", content);
			}
			return writeToDestination(fileName + ".pem", content);
		case "PKCS12":
		case "P12":
			return writeSecretToDestination(fileName + ".p12", content);
		case "JKS":
			return writeSecretToDestination(fileName + ".jks", content);
		case "BCFKS":
			return writeSecretToDestination(fileName + ".bcfks", content);
		default:
			getLogger().error("EJBCA returned the unknown response format '" + format + "'.");
			return null;
		}
	}

	private static String describeFormat(final String format) {
		switch (format) {
		case "DER":
		case "PEM":
			return "PEM certificate";
		case "PKCS7":
			return "PKCS#7 certificate";
		default:
			return format + " keystore";
		}
	}

	/**
	 * Writes the CA chain. For PKCS#7 responses EJBCA sends the chain as one PEM encoded PKCS#7, otherwise as a list
	 * of DER certificates.
	 */
	private File writeChain(final String format, final List<byte[]> chain, final String fileName)
			throws IOException, CertificateParsingException, CertificateEncodingException {
		if ("PKCS7".equals(format)) {
			return writeToDestination(fileName + "-chain.p7b", chain.get(0));
		}
		final List<Certificate> certificates = new ArrayList<>();
		for (final byte[] encoded : chain) {
			certificates.add(CertTools.getCertfromByteArray(encoded, Certificate.class));
		}
		return writeToDestination(fileName + "-chain.pem",
				CertTools.getPemFromCertificates(certificates).getBytes(StandardCharsets.US_ASCII));
	}

	/**
	 * Decodes a JSON array of base64 strings.
	 *
	 * @return the decoded values, or an empty list if the member is missing or null
	 */
	static List<byte[]> getEncodedList(final JsonObject json, final String memberName) {
		final List<byte[]> values = new ArrayList<>();
		final JsonElement element = json.get(memberName);
		if (element == null || element.isJsonNull()) {
			return values;
		}
		final JsonArray array = element.getAsJsonArray();
		for (final JsonElement value : array) {
			values.add(Base64.getDecoder().decode(value.getAsString()));
		}
		return values;
	}

	/**
	 * @return the members of a JSON array of strings or numbers, joined with ", ", or "-" if the member is missing,
	 *         null or empty
	 */
	static String joinArray(final JsonObject json, final String memberName) {
		final JsonElement element = json.get(memberName);
		if (element == null || element.isJsonNull() || element.getAsJsonArray().isEmpty()) {
			return "-";
		}
		final List<String> values = new ArrayList<>();
		for (final JsonElement value : element.getAsJsonArray()) {
			values.add(value.getAsString());
		}
		return String.join(", ", values);
	}

	/**
	 * Parses an integer option.
	 *
	 * @param defaultValue returned if the option was left out
	 * @return the value, or null if it is not an integer of at least <code>minimum</code> (the error has been logged)
	 */
	protected Integer readInteger(final ParameterContainer parameters, final String argument, final int defaultValue,
			final int minimum) {
		final String value = parameters.get(argument);
		if (StringUtils.isBlank(value)) {
			return defaultValue;
		}
		try {
			final int parsed = Integer.parseInt(value.trim());
			if (parsed >= minimum) {
				return parsed;
			}
		} catch (NumberFormatException e) {
			// Reported below
		}
		getLogger().error(argument + " must be an integer of at least " + minimum + ", but was '" + value + "'.");
		return null;
	}
}
