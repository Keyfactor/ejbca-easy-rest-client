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

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Enrolls an existing end entity with a client generated certificate request through
 * /v1/certificate/certificaterequest.
 */
public class CertificateRequestCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(CertificateRequestCommand.class);

	{
		registerCertificateRequestParameters();
		registerMandatoryArgument(USERNAME_ARG, "Username", "Username of an existing end entity.");
		registerEndEntityPasswordParameter("Enrollment password of the end entity.");
		registerMandatoryArgument(CA_ARG, "CA Name", "Name of the issuing CA.");
		registerFlag(INCLUDE_CHAIN_ARG, "Set this flag to also write the CA certificate chain.");
		registerDestinationParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String certificateRequest = readTextFile(parameters.get(REQUEST_FILE_ARG));
		if (certificateRequest == null) {
			return CommandResult.CLI_FAILURE;
		}
		final String username = parameters.get(USERNAME_ARG);
		final JsonObject request = new JsonObject();
		request.addProperty("certificate_request", certificateRequest);
		request.addProperty("certificate_request_type", getRequestType(parameters));
		request.addProperty("username", username);
		request.addProperty("password", parameters.get(PASSWORD_ARG));
		request.addProperty("certificate_authority_name", parameters.get(CA_ARG));
		request.addProperty("include_chain", parameters.containsKey(INCLUDE_CHAIN_ARG));
		final RestResponse response;
		try {
			response = post(V1_PATH + "/certificaterequest", request);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		return writeEnrollmentResponse(response, username);
	}

	@Override
	public String getMainCommand() {
		return "request";
	}

	@Override
	public String getCommandDescription() {
		return "Enroll an existing end entity with a client generated certificate request.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The certificate is written to <username>.pem in the destination directory. "
				+ "To also create the end entity, use 'certificate enroll'. " + SAFE_FILE_NAME_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
