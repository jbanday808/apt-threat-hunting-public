// Monitor harmless process and file requests without changing them.
// Find a Windows function using the installed Frida version.
function findApi(name) {
    // Defines a helper that accepts a Windows function name.
    return typeof Module.getExportByName === 'function'
    // Checks whether the older Frida lookup method is available.
        ? Module.getExportByName('kernel32.dll', name)
        // Finds the function in kernel32.dll using the older method.
        : Process.getModuleByName('kernel32.dll').getExportByName(name);
        // Otherwise, finds it using the newer Frida method.
}
// Ends the function lookup helper.

// Log the command line when the test program is launched.
Interceptor.attach(findApi('CreateProcessW'), {
    // Attaches a monitor to the process-creation function.
    onEnter(args) {
        // Runs this code when the function is called.
        if (args[1].isNull()) return;
        // Skips logging if the command-line pointer is null.
        const command = args[1].readUtf16String();
        // Reads the command line as Windows Unicode text.
        if (command && /hostname\.exe/i.test(command)) {
            // Checks for the test executable name.
            console.log('Process command: ' + command);
            // Prints the matching command line in the Frida console.
        }
        // Ends the command filter.
    }
    // Ends the process-call handler.
});
// Completes registration of the process monitor.

// Log the demo file path and requested access rights.
Interceptor.attach(findApi('CreateFileW'), {
    // Monitors the function that creates or opens a file.
    onEnter(args) {
        // Runs this code when the function is called.
        if (args[0].isNull()) return;
        // Skips logging if the file-name pointer is null.
        const file = args[0].readUtf16String();
        // Reads the file path as Windows Unicode text.
        if (file && file.toLowerCase().endsWith('telemetry-demo.txt')) {
            // Checks the end of the file path, ignoring letter case.
            console.log('Demo file: ' + file);
            // Prints the matching file path.
            console.log('Requested access: 0x'
            // Starts the message with a hexadecimal access label.
                + args[1].toUInt32().toString(16));
                // Displays the requested access flags in hexadecimal.
        }
        // Ends the file-name filter.
    }
    // Ends the file-call handler.
});
// Completes registration of the file monitor.
