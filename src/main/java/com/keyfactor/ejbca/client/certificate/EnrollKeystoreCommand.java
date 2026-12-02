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
 * Has EJBCA generate the keys and a keystore for an existing end entity through /v1/certificate/enrollkeystore.
 */
public class EnrollKeystoreCommand extends CertificateCommandBase {

	private static final Logger log = Logger.getLogger(EnrollKeystoreCommand.class);

	{
		registerMandatoryArgument(USERNAME_ARG, "Username",
				"Username of an existing end entity, with token type PKCS12, JKS or BCFKS.");
		registerEndEntityPasswordParameter("Enrollment password of the end entity, also used to protect the keystore.");
		registerMandatoryArgument(KEY_ALGORITHM_ARG, "Key algorithm", "Key algorithm, for example RSA or EC.");
		registerMandatoryArgument(KEY_SPECIFICATION_ARG, "Key specification",
				"Key specification, for example 3072 for RSA or secp256r1 for EC.");
		registerDestinationParameter();
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String username = parameters.get(USERNAME_ARG);
		final JsonObject request = new JsonObject();
		request.addProperty("username", username);
		request.addProperty("password", parameters.get(PASSWORD_ARG));
		request.addProperty("key_alg", parameters.get(KEY_ALGORITHM_ARG));
		request.addProperty("key_spec", parameters.get(KEY_SPECIFICATION_ARG));
		final RestResponse response;
		try {
			response = post(V1_PATH + "/enrollkeystore", request);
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
		return "enrollkeystore";
	}

	@Override
	public String getCommandDescription() {
		return "Have EJBCA generate keys and a keystore for an existing end entity.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The keystore type follows the end entity's token type. It is written to "
				+ "<username>.p12, .jks or .bcfks in the destination directory, readable only by its owner where the file "
				+ "system supports it, and the CA certificate chain to <username>-chain.pem. " + SAFE_FILE_NAME_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
