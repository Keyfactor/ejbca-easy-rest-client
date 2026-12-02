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

import java.util.Objects;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Checks whether a certificate is revoked, through
 * /v1/certificate/{issuer_dn}/{certificate_serial_number}/revocationstatus.
 */
public class RevocationStatusCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(RevocationStatusCommand.class);

	{
		registerCertificateIdParameters();
		registerJsonOutputParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final CertificateId certificate = readCertificateId(parameters);
		if (certificate == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = get(toCertificatePath(V1_PATH, certificate, "revocationstatus"));
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		if (isJsonOutput()) {
			log.info(response.getBody());
			return CommandResult.SUCCESS;
		}
		try {
			final JsonObject status = response.getBodyAsJsonObject();
			final String description = "Certificate with serial number " + certificate.serialNumber() + " from issuer "
					+ certificate.issuerDn();
			if (!Boolean.TRUE.equals(JsonUtil.getBoolean(status, "revoked"))) {
				log.info(description + " is not revoked.");
				return CommandResult.SUCCESS;
			}
			log.info(description + " is revoked.");
			log.info("Revocation reason: " + Objects.toString(JsonUtil.getString(status, "revocation_reason"), "-"));
			log.info("Revocation date: " + Objects.toString(JsonUtil.getString(status, "revocation_date"), "-"));
			final String invalidityDate = JsonUtil.getString(status, "invalidity_date");
			if (invalidityDate != null) {
				log.info("Invalidity date: " + invalidityDate);
			}
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			log.error("Could not read the revocation status response: " + e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "revocationstatus";
	}

	@Override
	public String getCommandDescription() {
		return "Check whether a certificate is revoked, and if so when and why.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Choose the certificate with " + ISSUER_ARG + " and " + SERIAL_NUMBER_ARG
				+ ", or with " + CERTIFICATE_ARG + ".";
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
