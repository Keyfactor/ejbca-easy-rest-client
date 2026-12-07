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
package com.keyfactor.ejbca.client;

import org.ejbca.ui.cli.infrastructure.command.CommandBase;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.Parameter;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterHandler;
import org.ejbca.ui.cli.infrastructure.parameter.enums.ParameterMode;

/**
 * Base class for all Erce commands. Commands that call the EJBCA REST API extend {@link ErceRestCommandBase}, which
 * adds the authentication keystore, hostname and server TLS options.
 */
public abstract class ErceCommandBase extends CommandBase {

	@Override
	public CommandResult execute(String... arguments) {
		final ParameterContainer parameters;
		try {
			parameters = parameterHandler.parseParameters(arguments);
		} catch (NullPointerException e) {
			// The parser prompts for passwords on System.console(), which is null when input is redirected or there
			// is no terminal, as in a script or a CI job
			if (System.console() != null || !hasPasswordPrompt(arguments)) {
				throw e;
			}
			getLogger().error("A password prompt was requested, but there is no console to prompt on. Give the password "
					+ "as an argument instead, for example with file:<path> to read it from a file.");
			return CommandResult.CLI_FAILURE;
		}
		if(parameters == null) {
			return CommandResult.CLI_FAILURE;
		}
		if (parameters.containsKey(ParameterHandler.HELP_KEY)) {
			printManPage();
			return CommandResult.SUCCESS;
		}

		ParameterContainer strippedParameters = stripSharedParameters(parameters);
		if (strippedParameters == null) {
			// There was an error in reading the shared parameters
			return CommandResult.CLI_FAILURE;
		} else {
			return execute(strippedParameters);
		}

	}

	/** @return true if one of the arguments is an option that prompts for a password */
	private boolean hasPasswordPrompt(final String... arguments) {
		for (final String argument : arguments) {
			final Parameter parameter = parameterHandler.getRegisteredParameter(argument);
			if (parameter != null && parameter.getParameterMode() == ParameterMode.PASSWORD) {
				return true;
			}
		}
		return false;
	}

	@Override
	public String getImplementationName() {
		return "Erce: Easy REST Client for EJBCA";
	}

	/**
	 * Strips all the shared parameters and records them as local members before
	 * passing them on. This class has no shared parameters of its own, so it returns a copy of all parameters.
	 *
	 * @return the remaining parameters, or null if a shared parameter was invalid (the error has been logged)
	 */
	protected ParameterContainer stripSharedParameters(ParameterContainer parameters) {
		return new ParameterContainer(parameters);
	}
}
