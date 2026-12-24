"""Build the fixed-vector MSVC programs from their local compilation units."""
import re
import toolchain as tool


def msvc(source, work, name, headers, library):
    main = source/(name+'.cpp')
    units = sorted(['runner']+[s.lower() for s in re.findall(
        r'defined\(GT_UNIT_([A-Z]+)\)', main.read_text(encoding='utf8'))])
    flags = [*tool.COMMON, '/I'+str(source)]
    if (source / 'common' / 'driver.h').is_file():
        flags.append('/I' + str(source / 'common'))
    libraries = []
    if 'cryptopp' in units:
        flags += [*tool.CPPOPT, '/I'+str(headers)]
        libraries.append(library)
    extra = []
    for folder, file in [('tiny','aes'),('bcon','sha256')]:
        directory = source/folder
        if not directory.is_dir():
            continue
        flags.append('/I'+str(directory))
        if folder=='tiny':
            flags += tool.TINYOPT
        tool.execute(work, file, [tool.CL, *flags, directory/(file+'.c')])
        extra.append(file+'.obj')
    objects = []
    for unit in units:
        obj = unit+'.obj'
        select = [] if unit=='runner' else ['/DGT_UNIT_'+unit.upper()]
        tool.execute(work,unit,[tool.CL,*flags,*tool.CXX,*select,'/Fo'+obj,main])
        objects.append(obj)
    tool.execute(work,'link',[tool.LINK,'/nologo','/INCREMENTAL:NO','/brepro','/opt:ref',
                              '/opt:icf','/nodefaultlib:oldnames.lib','/out:'+name+'.exe',
                              *tool.LIBS,*objects,*extra,*libraries,'kernel32.lib',
                              'advapi32.lib','bcrypt.lib'])
