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
package com.keyfactor.ejbca.client.ssh;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;

import org.apache.commons.lang3.StringUtils;
import org.ejbca.ui.cli.infrastructure.command.CommandResult;
import org.ejbca.ui.cli.infrastructure.parameter.ParameterContainer;

import com.keyfactor.ejbca.client.ErceRestCommandBase;

/**
 * Base class for the commands under <code>ssh</code>, which call the v1 SSH REST resource. This resource is only built
 * in EJBCA Enterprise. Both commands print one line in OpenSSH format, or write it to the file given with
 * {@value #OUT_ARG}.
 */
public abstract class SshCommandBase extends ErceRestCommandBase {

	protected static final String PATH = "/v1/ssh";
	protected static final String CA_ARG = "--ca";
	protected static final String OUT_ARG = "--out";

	/** Appended to the help text of every command. */
	protected static final String ENTERPRISE_HELP = " Requires EJBCA Enterprise with the SSH module. EJBCA Community "
			+ "Edition answers HTTP status 404, and an EJBCA without the SSH module answers 422.";

	private static final String MAIN_COMMAND = "ssh";

	{
		registerJsonOutputParameter();
	}

	@Override
	public String getMainCommand() {
		return MAIN_COMMAND;
	}

	@Override
	public String[] getCommandPath() {
		return new String[] { MAIN_COMMAND };
	}

	/** Registers the optional {@value #OUT_ARG} option. Check it with {@link #checkOutFile(ParameterContainer)}. */
	protected void registerOutParameter(final String description) {
		registerOptionalArgument(OUT_ARG, "filename", description + " Optional, the line is printed if left out. "
				+ "An existing file is replaced. Not with --json.");
	}

	/**
	 * Checks {@value #OUT_ARG} before the request is sent, so that a result EJBCA has already produced, such as an
	 * issued certificate, is not lost because the file can not be written.
	 *
	 * @return false if {@value #OUT_ARG} is combined with --json, is a directory, or its directory does not exist or
	 *         can not be written to (the error has been logged)
	 */
	protected boolean checkOutFile(final ParameterContainer parameters) {
		final String fileName = parameters.get(OUT_ARG);
		if (fileName == null) {
			return true;
		}
		if (isJsonOutput()) {
			getLogger().error(OUT_ARG + " can not be combined with --json.");
			return false;
		}
		if (StringUtils.isBlank(fileName)) {
			getLogger().error(OUT_ARG + " can not be blank.");
			return false;
		}
		final File file = new File(fileName);
		if (file.isDirectory()) {
			getLogger().error(OUT_ARG + " " + fileName + " is a directory. Give a file name.");
			return false;
		}
		final File directory = file.getAbsoluteFile().getParentFile();
		if (directory == null || !directory.isDirectory() || !directory.canWrite()) {
			getLogger().error("The directory of " + OUT_ARG + " " + fileName + " does not exist or can not be written to.");
			return false;
		}
		if (file.exists() && !file.canWrite()) {
			getLogger().error(OUT_ARG + " " + fileName + " exists and can not be written to.");
			return false;
		}
		return true;
	}

	/**
	 * @return true if {@value #OUT_ARG} names the same file as <code>otherFile</code>, so that writing it would replace
	 *         that file
	 */
	protected static boolean isOutFile(final ParameterContainer parameters, final String otherFile) {
		final String fileName = parameters.get(OUT_ARG);
		if (fileName == null || otherFile == null) {
			return false;
		}
		try {
			final Path out = Path.of(fileName).toAbsolutePath().normalize();
			final Path other = Path.of(otherFile).toAbsolutePath().normalize();
			// isSameFile also catches a symbolic link, or a different spelling of the same path
			return out.equals(other) || (Files.exists(out) && Files.exists(other) && Files.isSameFile(out, other));
		} catch (IOException | InvalidPathException e) {
			// Not comparable, so not reported as the same file; writing --out then fails on its own
			return false;
		}
	}

	/**
	 * Prints a line in OpenSSH format, or writes it, followed by a line break, to the {@value #OUT_ARG} file.
	 *
	 * @param what what the line is, for the message after writing, for example "SSH certificate"
	 * @return {@link CommandResult#SUCCESS}, or {@link CommandResult#FUNCTIONAL_FAILURE} if the file can not be
	 *         written (the error has been logged)
	 */
	protected CommandResult writeLine(final ParameterContainer parameters, final String line, final String what) {
		final String fileName = parameters.get(OUT_ARG);
		if (fileName == null) {
			getLogger().info(line);
			return CommandResult.SUCCESS;
		}
		try {
			// A public key or certificate, so the file is written with the default permissions
			Files.writeString(new File(fileName).toPath(), line + "\n",StandardCharsets.UTF_8);
		} catch (IOException e) {
			// The line is printed instead, so that a certificate EJBCA has already issued is not lost
			getLogger().error("Could not write " + fileName + ": " + e.getMessage() + ". The " + what + " is:");
			getLogger().error(line);
			return CommandResult.FUNCTIONAL_FAILURE;
		}
		getLogger().info(what + " written to " + fileName + ".");
		return CommandResult.SUCCESS;
	}
}
