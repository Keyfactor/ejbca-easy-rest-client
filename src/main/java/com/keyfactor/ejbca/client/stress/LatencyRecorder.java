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
package com.keyfactor.ejbca.client.stress;

import java.util.List;
import java.util.Locale;

import org.HdrHistogram.ConcurrentHistogram;
import org.HdrHistogram.Histogram;

/**
 * Records request latencies from all workers of a stress test, in microseconds. Memory use is fixed however many
 * requests are recorded, and recording takes no lock, so the measurement does not slow the workers down.
 */
final class LatencyRecorder {

	/** Three significant digits: percentiles are exact to within 0.1%. */
	private static final int SIGNIFICANT_DIGITS = 3;

	private final ConcurrentHistogram histogram = new ConcurrentHistogram(SIGNIFICANT_DIGITS);

	/** Records the time from startNanos, a value of {@link System#nanoTime()}, until now. */
	void recordSince(final long startNanos) {
		recordNanos(System.nanoTime() - startNanos);
	}

	/** Records a latency measured in nanoseconds. */
	void recordNanos(final long nanos) {
		histogram.recordValue(Math.max(0, nanos / 1000));
	}

	/** @return the latencies recorded so far; safe to call while workers are still recording */
	Summary summarize() {
		final Histogram copy = histogram.copy();
		if (copy.getTotalCount() == 0) {
			return new Summary(0, 0, 0, 0, 0, 0, 0);
		}
		return new Summary(copy.getTotalCount(), toMillis(copy.getMinValue()), copy.getMean() / 1000.0,
				toMillis(copy.getValueAtPercentile(50)), toMillis(copy.getValueAtPercentile(95)),
				toMillis(copy.getValueAtPercentile(99)), toMillis(copy.getMaxValue()));
	}

	private static double toMillis(final long micros) {
		return micros / 1000.0;
	}

	/** Latency statistics in milliseconds. All values are 0 if nothing was recorded. */
	record Summary(long count, double min, double mean, double p50, double p95, double p99, double max) {

		/** @return lines for the console report, each starting with two spaces */
		List<String> toReportLines() {
			return List.of("  Min:  " + format(min), "  Mean: " + format(mean), "  P50:  " + format(p50),
					"  P95:  " + format(p95), "  P99:  " + format(p99), "  Max:  " + format(max));
		}

		/** @return min, mean, p50, p95, p99 and max, comma separated, for a CSV row */
		String toCsv() {
			return String.join(",", format(min), format(mean), format(p50), format(p95), format(p99), format(max));
		}

		/** @return a value in milliseconds with microsecond precision, independent of the default locale */
		static String format(final double millis) {
			return String.format(Locale.ROOT, "%.3f", millis);
		}
	}
}
