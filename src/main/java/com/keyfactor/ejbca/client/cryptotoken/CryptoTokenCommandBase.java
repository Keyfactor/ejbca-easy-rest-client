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
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.keyfactor.ejbca.client.ErceRestCommandBase;

/**
 * Base class for the commands under <code>cryptotoken</code>, which call the v1 crypto token REST resource. This
 * resource is only built in EJBCA Enterprise.
 */
public abstract class CryptoTokenCommandBase extends ErceRestCommandBase {

	protected static final String NAME_ARG = "--name";
	protected static final String ALIAS_ARG = "--alias";

	/** Appended to the help text of every command. */
	protected static final String ENTERPRISE_HELP = " Requires EJBCA Enterprise. EJBCA answers HTTP status 422 for an "
			+ "unknown crypto token and 503 if the crypto token's device is unavailable.";

	private static final String MAIN_COMMAND = "cryptotoken";
	private static final String PATH = "/v1/cryptotoken/";

	{
		registerMandatoryArgument(NAME_ARG, "Crypto token name", "Name of the crypto token, as shown in the CA UI.");
	}

	@Override
	public String getMainCommand() {
		return MAIN_COMMAND;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAIN_COMMAND };
	}

	/** Registers the mandatory {@value #ALIAS_ARG} option. Read it with {@link #readAlias(ParameterContainer)}. */
	protected void registerAliasParameter(final String description) {
		registerMandatoryArgument(ALIAS_ARG, "Key pair alias", description);
	}

	/** @return the crypto token name, or null if it is blank (the error has been logged) */
	protected String readName(final ParameterContainer parameters) {
		return readNonBlank(parameters, NAME_ARG);
	}

	/** @return the key pair alias, or null if it is blank (the error has been logged) */
	protected String readAlias(final ParameterContainer parameters) {
		return readNonBlank(parameters, ALIAS_ARG);
	}

	private String readNonBlank(final ParameterContainer parameters, final String argument) {
		final String value = parameters.get(argument);
		if (StringUtils.isBlank(value)) {
			getLogger().error(argument + " can not be blank.");
			return null;
		}
		return value;
	}

	/** @return the path of the crypto token's resource, with the name encoded, followed by <code>/</code> */
	protected static String tokenPath(final String name) {
		return PATH + encodePathSegment(name) + "/";
	}
}
