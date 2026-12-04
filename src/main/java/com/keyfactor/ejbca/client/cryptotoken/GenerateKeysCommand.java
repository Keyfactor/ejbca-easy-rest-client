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

import java.util.List;
import java.util.Locale;

import org.apache.commons.lang3.StringUtils;
import org.apache.log4j.Logger;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.google.gson.JsonObject;
import com.keyfactor.ejbca.client.RestCallException;
import com.keyfactor.ejbca.client.RestResponse;

/**
 * Generates a key pair in a crypto token, through /v1/cryptotoken/{cryptotoken_name}/generatekeys.
 */
public class GenerateKeysCommand extends CryptoTokenCommandBase {

	private static final Logger log = Logger.getLogger(GenerateKeysCommand.class);

	private static final String KEY_SPEC_ARG = "--keyspec";
	private static final String KEY_ALG_ARG = "--keyalg";
	private static final String KEY_USAGE_ARG = "--keyusage";

	/** The key usages EJBCA accepts, from its <code>KeyPairTemplate</code> enum. */
	private static final List<String> KEY_USAGES = List.of("SIGN", "ENCRYPT", "SIGN_ENCRYPT");

	{
		registerAliasParameter("Alias of the new key pair. It must not be in use in the crypto token. The alias of a "
				+ "composite key must end in -COMPOSITE.");
		registerMandatoryArgument(KEY_SPEC_ARG, "Key specification",
				"Key size, curve or algorithm name, for example 4096 (with " + KEY_ALG_ARG + " RSA), secp256r1, Ed25519, "
						+ "ML-DSA-65 or SLH-DSA-SHA2-128S. For a composite key, the whole composite algorithm.");
		registerOptionalArgument(KEY_ALG_ARG, "Key algorithm",
				"Key algorithm, needed for some key specifications, such as RSA. For EC, EJBCA reads the curve from "
						+ KEY_SPEC_ARG + ". For a composite key, leave it out or give the same value as " + KEY_SPEC_ARG
						+ ".");
		registerOptionalArgument(KEY_USAGE_ARG, "Key usage", "One of " + String.join(", ", KEY_USAGES)
				+ ". Only some crypto tokens, such as PKCS#11 NG, use it. Default: SIGN.");
	}

	@Override
	protected CommandResult execute(final ParameterContainer parameters) {
		final String name = readName(parameters);
		final String alias = readAlias(parameters);
		if (name == null || alias == null) {
			return CommandResult.CLI_FAILURE;
		}
		final String keySpec = parameters.get(KEY_SPEC_ARG);
		if (StringUtils.isBlank(keySpec)) {
			log.error(KEY_SPEC_ARG + " can not be blank.");
			return CommandResult.CLI_FAILURE;
		}
		final JsonObject body = new JsonObject();
		body.addProperty("key_pair_alias", alias);
		body.addProperty("key_spec", keySpec.trim());
		final String keyAlg = parameters.get(KEY_ALG_ARG);
		if (!StringUtils.isBlank(keyAlg)) {
			body.addProperty("key_alg", keyAlg.trim());
		}
		final String keyUsage = parameters.get(KEY_USAGE_ARG);
		if (keyUsage != null) {
			final String usage = keyUsage.trim().toUpperCase(Locale.ROOT);
			if (!KEY_USAGES.contains(usage)) {
				log.error(KEY_USAGE_ARG + " must be one of " + String.join(", ", KEY_USAGES) + ", not '" + keyUsage + "'.");
				return CommandResult.CLI_FAILURE;
			}
			body.addProperty("key_usage", usage);
		}
		final RestResponse response;
		try {
			response = post(tokenPath(name) + "generatekeys", body);
		} catch (RestCallException e) {
			log.error(e.getMessage());
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		if (!response.isSuccess()) {
			return reportFailure(response);
		}
		log.info("Key pair '" + alias + "' generated in crypto token '" + name + "'.");
		return CommandResult.SUCCESS;
	}

	@Override
	public String getMainCommand() {
		return "generatekeys";
	}

	@Override
	public String getCommandDescription() {
		return "Generate a key pair in a crypto token.";
	}

	@Override
	public String getFullHelpText() {
		return getCommandDescription() + " Examples: " + KEY_ALG_ARG + " RSA " + KEY_SPEC_ARG + " 4096; " + KEY_SPEC_ARG
				+ " secp256r1; " + KEY_SPEC_ARG + " ML-DSA-65. EJBCA checks which algorithms the crypto token supports, "
				+ "and answers HTTP status 422 if the alias is in use or the algorithm and specification are not "
				+ "supported." + ENTERPRISE_HELP;
	}

	@Override
	protected Logger getLogger() {
		return log;
	}
}
