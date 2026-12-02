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

import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Imports an already issued certificate into EJBCA, as the <code>ca importcert</code> CLI command does, through
 * /v2/certificate/import.
 */
public class ImportCertificateCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(ImportCertificateCommand.class);

	private static final String STATUS_ARG = "--status";
	private static final String EMAIL_ARG = "--email";
	private static final String REVOCATION_REASON_ARG = "--revocationreason";
	private static final String REVOCATION_DATE_ARG = "--revocationdate";
	private static final String OVERWRITE_ARG = "--overwrite";
	private static final String STRICT_ARG = "--strict";

	private static final String DEFAULT_STATUS = "ACTIVE";
	/** EJBCA's status for a request where some certificates were imported and some were not. */
	private static final int MULTI_STATUS = 207;

	{
		registerMandatoryArgument(CERTIFICATE_ARG, "filename", "A PEM file with the one certificate to import.");
		registerMandatoryArgument(USERNAME_ARG, "Username", "Username of the end entity to file the certificate under.");
		registerMandatoryArgument(CA_ARG, "CA Name", "Name of the CA that issued the certificate.");
		registerMandatoryArgument(CERTIFICATE_PROFILE_ARG, "Certificate Profile Name", "Certificate profile name.");
		registerMandatoryArgument(END_ENTITY_PROFILE_ARG, "End Entity Profile Name", "End entity profile name.");
		registerOptionalArgument(STATUS_ARG, "status", "ACTIVE or REVOKED. Default: " + DEFAULT_STATUS);
		registerOptionalArgument(EMAIL_ARG, "Email", "Email address of the end entity.");
		registerOptionalArgument(REVOCATION_REASON_ARG, "reason",
				"Revocation reason for a REVOKED certificate, for example KEY_COMPROMISE.");
		registerOptionalArgument(REVOCATION_DATE_ARG, "date",
				"Revocation date for a REVOKED certificate, as an ISO 8601 date such as 2026-01-01T00:00:00Z.");
		registerFlag(OVERWRITE_ARG, "Set this flag to allow overwriting an existing, revoked end entity.");
		registerFlag(STRICT_ARG, "Set this flag to check that the CA's subject DN matches the certificate's issuer DN.");
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String certificateFile = parameters.get(CERTIFICATE_ARG);
		final List<X509Certificate> certificates = readPemCertificates(certificateFile);
		if (certificates == null) {
			return CommandResult.CLI_FAILURE;
		}
		if (certificates.size() != 1) {
			log.error("Certificate file " + certificateFile + " must contain exactly one certificate, but contains "
					+ certificates.size() + ".");
			return CommandResult.CLI_FAILURE;
		}
		final String encodedCertificate;
		try {
			// EJBCA wants base64 DER, not PEM
			encodedCertificate = Base64.getEncoder().encodeToString(certificates.get(0).getEncoded());
		} catch (CertificateEncodingException e) {
			log.error("Certificate in " + certificateFile + " can not be encoded: " + e.getMessage());
			return CommandResult.CLI_FAILURE;
		}

		final String status = parameters.get(STATUS_ARG);
		final JsonObject item = new JsonObject();
		item.addProperty("certificate", encodedCertificate);
		item.addProperty("username", parameters.get(USERNAME_ARG));
		item.addProperty("status", StringUtils.isBlank(status) ? DEFAULT_STATUS : status.toUpperCase(Locale.ROOT));
		addIfNotBlank(item, "email", parameters.get(EMAIL_ARG));
		addIfNotBlank(item, "revocation_reason", parameters.get(REVOCATION_REASON_ARG));
		addIfNotBlank(item, "revocation_date", parameters.get(REVOCATION_DATE_ARG));
		final JsonArray items = new JsonArray();
		items.add(item);
		final JsonObject request = new JsonObject();
		request.addProperty("ca_name", parameters.get(CA_ARG));
		request.addProperty("end_entity_profile", parameters.get(END_ENTITY_PROFILE_ARG));
		request.addProperty("certificate_profile", parameters.get(CERTIFICATE_PROFILE_ARG));
		request.addProperty("overwrite", parameters.containsKey(OVERWRITE_ARG));
		request.addProperty("strict", parameters.containsKey(STRICT_ARG));
		request.add("certificates", items);

		final RestResponse response;
		try {
			response = post(V2_PATH + "/import", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
		} else {
			reportResults(response);
		}
		return response.getStatusCode() == MULTI_STATUS ? CommandResult.FUNCTIONAL_FAILURE : CommandResult.SUCCESS;
	}

	/** Logs the result for each certificate: what was imported, or why it was not. */
	private void reportResults(final RestResponse response) {
		try {
			final JsonObject json = response.getBodyAsJsonObject();
			final JsonElement results = json.get("results");
			if (results == null || results.isJsonNull()) {
				log.info(JsonUtil.getString(json, "message"));
				return;
			}
			for (final JsonElement element : results.getAsJsonArray()) {
				final JsonObject result = element.getAsJsonObject();
				if (Boolean.TRUE.equals(JsonUtil.getBoolean(result, "success"))) {
					log.info("Certificate with serial number " + JsonUtil.getString(result, "certificate_serial_number")
							+ " from issuer " + JsonUtil.getString(result, "issuer_dn") + " was imported for "
							+ JsonUtil.getString(result, "username") + " with status " + JsonUtil.getString(result, "status")
							+ ".");
				} else {
					log.error("The certificate for " + JsonUtil.getString(result, "username") + " was not imported: "
							+ JsonUtil.getString(result, "error_message"));
				}
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("Could not read the import response: " + e.getMessage());
		}
	}

	@Override
	public String getMainCommand() {
		return "import";
	}

	@Override
	public String getCommandDescription() {
		return "Import an already issued certificate into EJBCA, as 'ca importcert' in the EJBCA CLI does.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Imports one certificate per run. This must be run against the EJBCA node "
				+ "that hosts the CA; it is not passed on to other nodes.";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
