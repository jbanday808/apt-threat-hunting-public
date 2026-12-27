// Monitor harmless process and file requests without changing them.
// Find a Windows API using the installed Frida version.
function findApi(name) {
    return typeof Module.getExportByName === 'function'
        ? Module.getExportByName('kernel32.dll', name)
        : Process.getModuleByName('kernel32.dll').getExportByName(name);
}

// Log the command line when the test program is launched.
Interceptor.attach(findApi('CreateProcessW'), {
    onEnter(args) {
        if (args[1].isNull()) return;
        const command = args[1].readUtf16String();
        if (command && /hostname\.exe/i.test(command)) {
            console.log('Process command: ' + command);
        }
    }
});

// Log the demo file path and requested access rights.
Interceptor.attach(findApi('CreateFileW'), {
    onEnter(args) {
        if (args[0].isNull()) return;
        const file = args[0].readUtf16String();
        if (file && file.toLowerCase().endsWith('telemetry-demo.txt')) {
            console.log('Demo file: ' + file);
            console.log('Requested access: 0x'
                + args[1].toUInt32().toString(16));
        }
    }
});
