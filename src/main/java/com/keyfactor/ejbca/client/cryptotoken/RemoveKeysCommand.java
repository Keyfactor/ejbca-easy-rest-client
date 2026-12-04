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

import com.google.gson.JsonElement;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Removes a key pair from a crypto token, through /v1/cryptotoken/{cryptotoken_name}/{key_pair_alias}/removekeys.
 */
public class RemoveKeysCommand extends CryptoTokenCommandBase {

	private static final Logger log = Logger.getLogger(RemoveKeysCommand.class);

	private static final int UNPROCESSABLE_ENTITY = 422;

	{
		registerAliasParameter("Alias of the key pair to remove.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String name = readName(parameters);
		final String alias = readAlias(parameters);
		if (name == null || alias == null) {
			return CommandResult.CLI_FAILURE;
		}
		final RestResponse response;
		try {
			response = post(tokenPath(name) + encodePathSegment(alias) + "/removekeys", (JsonElement) null);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			final CommandResult result = reportFailure(response);
			if (response.getStatusCode() == UNPROCESSABLE_ENTITY) {
				// For an unknown alias, EJBCA's message is the one for a failed key generation. A soft crypto token
				// that is not active gives the same answer, since its keys can not be read.
				log.error("Check that the crypto token exists, is active, and has a key pair with the alias '" + alias
						+ "'.");
			}
			return result;
		}
		log.info("Key pair '" + alias + "' removed from crypto token '" + name + "'.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "removekeys";
	}

	@Override
	public String getCommandDescription() {
		return "Remove a key pair from a crypto token.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " The key pair is removed at once, without confirmation, and can not be "
				+ "restored. A CA or key binding that uses it stops working." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
