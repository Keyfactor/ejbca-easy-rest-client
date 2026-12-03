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
package com.keyfactor.ejbca.client.system;

import com.keyfactor.ejbca.client.ErceRestCommandBase;

/**
 * Base class for the commands under <code>system</code>, which call the v1 system REST resource.
 */
public abstract class SystemCommandBase extends ErceRestCommandBase {

	private static final String MAIN_COMMAND = "system";

	@Override
	public String getMainCommand() {
		return MAIN_COMMAND;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAIN_COMMAND };
	}
}
