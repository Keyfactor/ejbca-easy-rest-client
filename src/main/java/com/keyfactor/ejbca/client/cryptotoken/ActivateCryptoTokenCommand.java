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
package com.keyfactor.ejbca.client.cryptotoken;

import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Activates a crypto token with its activation code, through /v1/cryptotoken/{cryptotoken_name}/activate.
 */
public class ActivateCryptoTokenCommand extends CryptoTokenCommandBase {

	private static final Logger log = Logger.getLogger(ActivateCryptoTokenCommand.class);

	private static final String ACTIVATION_CODE_ARG = "--activationcode";
	private static final String ACTIVATION_CODE_PROMPT_ARG = "-p";

	{
		// Mandatory: EJBCA reads the code without a null check, so a request without one gives a 500
		registerSecretParameter(ACTIVATION_CODE_ARG, ACTIVATION_CODE_PROMPT_ARG, "activation code", true,
				"Activation code (PIN) of the crypto token.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String name = readName(parameters);
		if (name == null) {
			return CommandResult.CLI_FAILURE;
		}
		final JsonObject body = new JsonObject();
		body.addProperty("activation_code", parameters.get(ACTIVATION_CODE_ARG));
		final RestResponse response;
		try {
			response = put(tokenPath(name) + "activate", body);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		log.info("Crypto token '" + name + "' activated.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "activate";
	}

	@Override
	public String getCommandDescription() {
		return "Activate a crypto token with its activation code.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " A wrong activation code, or a missing smart card or PED key, gives HTTP "
				+ "status 422." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
