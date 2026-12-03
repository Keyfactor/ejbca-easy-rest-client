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
package com.keyfactor.ejbca.client.ca.management;

import java.io.File;
import java.io.IOException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.enums.MandatoryMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;
import org.ejbca.ui.cli.infrastructure.parameter.enums.StandaloneMode;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;
import com.keyfactor.util.CertTools;

/**
 * Makes a CA create a certificate signing request, through /v1/ca/{issuer_dn}/generatecsr.
 */
public class GenerateCsrCommand extends CaCommandBase {

	private static final Logger log = Logger.getLogger(GenerateCsrCommand.class);

	private static final String ISSUER_DN_ARG = "--issuerdn";
	private static final String KEY_PAIR_ARG = "--keypair";
	private static final String CHAIN_ARG = "--chain";
	private static final String FORMAT_ARG = "--format";

	/** The key pair value that makes EJBCA generate a new key pair for the request. */
	static final String GENERATE_NEW = "GENERATE_NEW";
	private static final String DER = "DER";
	private static final String PEM = "PEM";

	{
		registerParameter(new Parameter(ISSUER_DN_ARG, "Issuer DN", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"Subject DN of the CA, written exactly as EJBCA shows it, for example \"CN=Example CA,O=Example,C=SE\"."));
		registerParameter(new Parameter(KEY_PAIR_ARG, "alias", MandatoryMode.MANDATORY, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Alias of the key pair in the CA's crypto token to make the request with, or "
						+ GENERATE_NEW + " to have EJBCA generate a new key pair with the same key specification as the "
						+ "CA's current signing key."));
		registerParameter(new Parameter(CHAIN_ARG, "filename", MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT,
				"A PEM file with the certificate chain of the CA that will sign the request. Optional. EJBCA stores it "
						+ "with the CA."));
		registerParameter(new Parameter(FORMAT_ARG, DER + "|" + PEM, MandatoryMode.OPTIONAL, StandaloneMode.FORBID,
				ParameterMode.ARGUMENT, "Format of the request file. Default: " + DER + "."));
		registerDestinationParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String issuerDn = parameters.get(ISSUER_DN_ARG);
		if (StringUtils.isBlank(issuerDn)) {
			log.error(ISSUER_DN_ARG + " can not be empty.");
			return CommandResult.CLI_FAILURE;
		}
		// EJBCA only recognizes GENERATE_NEW in upper case, and would treat other casings as a key alias
		final String keyPair = GENERATE_NEW.equalsIgnoreCase(parameters.get(KEY_PAIR_ARG).trim()) ? GENERATE_NEW
				: parameters.get(KEY_PAIR_ARG);
		final String format = parameters.containsKey(FORMAT_ARG)
				? parameters.get(FORMAT_ARG).trim().toUpperCase(Locale.ROOT) : DER;
		if (!DER.equals(format) && !PEM.equals(format)) {
			log.error(FORMAT_ARG + " must be " + DER + " or " + PEM + ", not '" + parameters.get(FORMAT_ARG) + "'.");
			return CommandResult.CLI_FAILURE;
		}
		final JsonObject request = new JsonObject();
		request.addProperty("key_pair", keyPair);
		request.addProperty("response_format", format);
		if (parameters.containsKey(CHAIN_ARG)) {
			final JsonArray chain = readChain(parameters.get(CHAIN_ARG));
			if (chain == null) {
				return CommandResult.CLI_FAILURE;
			}
			request.add("certificate_chain", chain);
		}
		final RestResponse response;
		try {
			response = put("/v1/ca/" + encodePathSegment(issuerDn) + "/generatecsr", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		try {
			final File file = writeToDestination(issuerDn + "_csr." + format.toLowerCase(Locale.ROOT),
					response.getBodyBytes());
			log.info("Wrote the certificate signing request for CA '" + issuerDn + "' to " + file.getAbsolutePath());
		} catch (IOException e) {
			log.error("Could not write the certificate signing request: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	/**
	 * Reads the certificate chain, one PEM certificate per array entry, which is the form EJBCA parses.
	 *
	 * @return the chain, or null if the file can not be read (the error has been logged)
	 */
	private JsonArray readChain(final String fileName) {
		final List<X509Certificate> certificates = readPemCertificates(fileName);
		if (certificates == null) {
			return null;
		}
		final JsonArray chain = new JsonArray();
		try {
			for (final X509Certificate certificate : certificates) {
				chain.add(CertTools.getPemFromCertificate(certificate));
			}
		} catch (CertificateEncodingException e) {
			log.error("Could not encode a certificate in " + fileName + ": " + e.getMessage());
			return null;
		}
		return chain;
	}

	@Override
	public String getMainCommand() {
		return "generatecsr";
	}

	@Override
	public String getCommandDescription() {
		return "Make a CA create a certificate signing request (CSR).";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Use it to have the CA certified by an external CA, or to renew it. "
				+ "This is not a read-only call: the administrator needs the access rule to renew CAs, the key pair "
				+ "becomes the CA's next signing key, and with " + CHAIN_ARG + " the chain is stored with the CA. "
				+ "The file is named after the issuer DN, for example CN=Example CA,O=Example,C=SE_csr.der, and "
				+ "replaces any file with the same name. In the file name, every character except letters, digits, "
				+ "spaces and . , = _ + - is replaced with _, so the file is always written inside the destination "
				+ "directory. For example the issuer DN CN=Example CA,O=AT&T,C=SE gives CN=Example CA,O=AT_T,C=SE_csr.der.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
