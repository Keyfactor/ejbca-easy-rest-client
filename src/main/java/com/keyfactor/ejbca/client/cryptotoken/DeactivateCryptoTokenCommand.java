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

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonParseException;
import com.keyfactor.ejbca.client.JsonUtil;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Deactivates a crypto token, through /v1/cryptotoken/{cryptotoken_name}/deactivate.
 */
public class DeactivateCryptoTokenCommand extends CryptoTokenCommandBase {

	private static final Logger log = Logger.getLogger(DeactivateCryptoTokenCommand.class);

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String name = readName(parameters);
		if (name == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = put(tokenPath(name) + "deactivate", null);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		// EJBCA's message says whether the token was reactivated at once because of auto-activation. That is still a
		// success to EJBCA, so it is printed as is rather than matched, since the text can change between versions.
		String message = null;
		try {
			message = JsonUtil.getString(response.getBodyAsJsonObject(), "message");
		} catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			// Reported below without EJBCA's message
		}
		log.info(StringUtils.isBlank(message) ? "Crypto token '" + name + "' deactivated." : message);
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "deactivate";
	}

	@Override
	public String getCommandDescription() {
		return "Deactivate a crypto token.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Prints EJBCA's message. A crypto token with auto-activation is reactivated "
				+ "at once; EJBCA then says so and the command still succeeds, so a script must not assume that the "
				+ "crypto token is inactive afterwards." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
