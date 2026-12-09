using Framework;
using Framework.Cryptography;
using Framework.IO;
using Framework.Logging;
using HermesProxy.Enums;
using HermesProxy.World.Enums;
using HermesProxy.World.Objects;
using HermesProxy.World.Server.Packets;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;

namespace HermesProxy.World.Client
{
    public enum WardenCMSG
    {
        // Client->Server
        MODULE_MISSING                  = 0,
        MODULE_OK                       = 1,
        CHEAT_CHECKS_RESULT             = 2,
        MEM_CHECKS_RESULT               = 3,        // only sent if MEM_CHECK bytes doesn't match
        HASH_RESULT                     = 4,
        MODULE_FAILED                   = 5,        // this is sent when client failed to load uploaded module due to cache fail
    };

    public enum WardenSMSG
    {
        // Server->Client
        MODULE_USE                      = 0,
        MODULE_CACHE                    = 1,
        CHEAT_CHECKS_REQUEST            = 2,
        MODULE_INITIALIZE               = 3,
        MEM_CHECKS_REQUEST              = 4,        // byte len; whole(!EOF) { byte unk(1); byte index(++); string module(can be 0); int offset; byte len; byte[] bytes_to_compare[len]; }
        HASH_REQUEST                    = 5
    };

    public enum WindowsScanType
    {
        READ_MEMORY = 0,
        FIND_MODULE_BY_NAME,
        FIND_MEM_IMAGE_CODE_BY_HASH,
        FIND_CODE_BY_HASH,
        HASH_CLIENT_FILE,
        GET_LUA_VARIABLE,
        API_CHECK,
        FIND_DRIVER_BY_NAME,
        CHECK_TIMING_VALUES,
        MAX_SCAN_TYPE
    };

    public class WardenModule
    {
        public string Hash;
        public string Key;
        public uint Size;
        public List<ChallengeResponseKey> CRK = new List<ChallengeResponseKey>();

        // offset into module of the memory reading function which is modified by some hacks
        public uint MemoryRead;

        // offset into module of the page scan check function which is modified by some hacks
        public uint PageScanCheck;

        // mapping of scan function to the numerical value of the opcode
        public byte[] Opcodes = new byte[9]{ 0, 0, 0, 0, 0, 0, 0, 0, 0 };

        public class ChallengeResponseKey
        {
            public byte[] seed = new byte[16];
            public byte[] reply = new byte[20];
            public byte[] clientKey = new byte[16];
            public byte[] serverKey = new byte[16];
        }

        public WindowsScanType GetWindowsScanType(byte opcode)
        {
            for (int i = 0; i < 9; i++)
            {
                if (Opcodes[i] == opcode)
                    return (WindowsScanType)i;
            }
            return WindowsScanType.MAX_SCAN_TYPE;
        }
    }

    public class WardenKeyGenerator
    {
        public WardenKeyGenerator(byte[] buff, int size)
        {
            int halfSize = size / 2;

            sh = System.Security.Cryptography.SHA1.Create();
            sh.TransformFinalBlock(buff, 0, halfSize);
            o1 = sh.Hash;

            sh.Initialize();
            sh.TransformFinalBlock(buff, halfSize, size - halfSize);
            o2 = sh.Hash;

            FillUp();
        }

        public void Generate(byte[] buf, uint sz)
        {
            for (uint i = 0; i < sz; ++i)
            {
                if (taken == 20)
                    FillUp();

                buf[i] = o0[taken];
                taken++;
            }
        }

        void FillUp()
        {
            sh.Initialize();
            sh.TransformBlock(o1, 0, 20, o1, 0);
            sh.TransformBlock(o0, 0, 20, o0, 0);
            sh.TransformFinalBlock(o2, 0, 20);
            o0 = sh.Hash;

            taken = 0;
        }

        System.Security.Cryptography.SHA1 sh;
        uint taken;
        byte[] o0 = new byte[20];
        byte[] o1 = new byte[20];
        byte[] o2 = new byte[20];
    }

    public partial class WorldClient
    {
        ARC4 _inputCrypto;
        ARC4 _outputCrypto;
        byte _xor;
        FileStream _legacyClient;

        [PacketHandler(Opcode.SMSG_WARDEN_DATA)]
        void HandleWardenData(WorldPacket packet)
        {
            if (_inputCrypto == null && _outputCrypto == null)
            {
                // Initialize packet encryption
                WardenKeyGenerator wk = new WardenKeyGenerator(GetSession().AuthClient.GetSessionKey(), GetSession().AuthClient.GetSessionKey().Length);
                byte[] inputKey = new byte[16];
                wk.Generate(inputKey, 16);
                byte[] outputKey = new byte[16];
                wk.Generate(outputKey, 16);
                _inputCrypto = new ARC4(inputKey);
                _outputCrypto = new ARC4(outputKey);
                _xor = inputKey[0];

                // Open legacy client for reading
                if (!String.IsNullOrEmpty(Settings.LegacyClientPath) &&
                    Settings.ReportedOS.Equals("Win"))
                {
                    try
                    {
                        string exePath = Path.Combine(Settings.LegacyClientPath, "Wow.exe");
                        _legacyClient = File.OpenRead(exePath);
                    }
                    catch (Exception ex)
                    {
                        Log.Print(LogType.Error, $"Failed to open legacy client for reading. Reason: {ex.Message}");
                    }
                }
                
            }

            byte[] buf = packet.ReadToEnd();
            _outputCrypto.Process(buf, 0, buf.Length);
            CheckOpcode(new ByteBuffer(buf));
        }

        void CheckOpcode(ByteBuffer buffer)
        {
            var opcode = (WardenSMSG)buffer.ReadUInt8();
            Log.Print(LogType.Debug, $"Received opcode {opcode}");

            switch (opcode)
            {
                case WardenSMSG.MODULE_USE:
                {
                    if (Settings.ReportedOS.Equals("Win"))
                        InitializeWardenWinModules();
                    else
                        InitializeWardenMacModules();

                    HandleModuleUse(new ByteBuffer(buffer.ReadToEnd()));

                    if (Settings.ReportedOS.Equals("Win"))
                    {
                        InitializeWardenWinScriptedScans();
                        InitializeWardenWinReadMemoryAnswers();
                        InitializeWardenWinFindCodeAnswers();
                        InitializeWardenWinHashFileAnswers();
                        InitializeWardenWinLuaVariableAnswers();
                    }
                    break;
                }
                case WardenSMSG.CHEAT_CHECKS_REQUEST:
                {
                    HandleCheatChecksRequest(new ByteBuffer(buffer.ReadToEnd()));
                    break;
                }
                case WardenSMSG.MODULE_INITIALIZE:
                {
                    HandleModuleInitialize(new ByteBuffer(buffer.ReadToEnd()));
                    break;
                }
                case WardenSMSG.HASH_REQUEST:
                {
                    HandleHashRequest(new ByteBuffer(buffer.ReadToEnd()));
                    break;
                }
                default:
                {
                    Log.Print(LogType.Warn, $"Unsupported warden opcode {opcode}");
                    break;
                }
            }
        }

        void SendWardenPacket(ByteBuffer buffer)
        {
            byte[] data = buffer.GetData();
            _inputCrypto.Process(data, 0, data.Length);

            WorldPacket packet = new WorldPacket(Opcode.CMSG_WARDEN_DATA);
            packet.WriteBytes(data);
            SendPacket(packet);
        }

        List<WardenModule> _windowsModules = new List<WardenModule>();
        List<WardenModule> _macModules = new List<WardenModule>();
        WardenModule _module;
        WardenModule.ChallengeResponseKey _crk;

        public void ReadCRK(WardenModule module, string name)
        {
            // Determine path
            var assembly = Assembly.GetExecutingAssembly();
            string resourcePath = "HermesProxy.WardenModules." + name + ".cr";

            using (Stream stream = assembly.GetManifestResourceStream(resourcePath))
            using (BinaryReader reader = new BinaryReader(stream))
            {
                module.MemoryRead = reader.ReadUInt32();
                module.PageScanCheck = reader.ReadUInt32();
                for (int i = 0; i < 9; i++)
                    module.Opcodes[i] = reader.ReadByte();

                while (reader.BaseStream.Position != reader.BaseStream.Length)
                {
                    WardenModule.ChallengeResponseKey crk = new WardenModule.ChallengeResponseKey();
                    for (int i = 0; i < 16; i++)
                        crk.seed[i] = reader.ReadByte();
                    for (int i = 0; i < 20; i++)
                        crk.reply[i] = reader.ReadByte();
                    for (int i = 0; i < 16; i++)
                        crk.clientKey[i] = reader.ReadByte();
                    for (int i = 0; i < 16; i++)
                        crk.serverKey[i] = reader.ReadByte();
                    module.CRK.Add(crk);
                }
            }
        }

        void InitializeWardenWinModules()
        {
            WardenModule module;

            #region Module020F5AF2B0D646B81D7C15542B1339D1
            module = new WardenModule();
            module.Key = "23EE751509825ECFA04BDD70229FA74F";
            module.Hash = "D139132B54157C1DB846D6B0F25A0F02";
            module.Size = 18839;
            ReadCRK(module, "020F5AF2B0D646B81D7C15542B1339D1");
            _windowsModules.Add(module);
            #endregion

            #region Module026D6F30D63DD8B030055287E55C3006
            module = new WardenModule();
            module.Key = "A5E8757F441337B400F2C5B6E8E15E36";
            module.Hash = "06305CE587520530B0D83DD6306F6D02";
            module.Size = 19562;
            ReadCRK(module, "026D6F30D63DD8B030055287E55C3006");
            _windowsModules.Add(module);
            #endregion

            #region Module037305742612D62CA9E17D634487EA42
            module = new WardenModule();
            module.Key = "D601CCD40554C6D4904B4EE106405820";
            module.Hash = "42EA8744637DE1A92CD6122674057303";
            module.Size = 19027;
            ReadCRK(module, "037305742612D62CA9E17D634487EA42");
            _windowsModules.Add(module);
            #endregion

            #region Module0AC0C5599EB0FA9FC3392907F3A2918C
            module = new WardenModule();
            module.Key = "197F8506F336183AEE178F73702351C1";
            module.Hash = "8C91A2F3072939C39FFAB09E59C5C00A";
            module.Size = 18722;
            ReadCRK(module, "0AC0C5599EB0FA9FC3392907F3A2918C");
            _windowsModules.Add(module);
            #endregion

            #region Module0BE6B21C37F937401FB34650408C4C55
            module = new WardenModule();
            module.Key = "8F09F650FB9010BCABB8D913DFA9033E";
            module.Hash = "554C8C405046B31F4037F9371CB2E60B";
            module.Size = 18563;
            ReadCRK(module, "0BE6B21C37F937401FB34650408C4C55");
            _windowsModules.Add(module);
            #endregion

            #region Module17E3A1C32BFDC91B0E6746DC11C6AB20
            module = new WardenModule();
            module.Key = "002DAE402B52CE0097695A237BD9A475";
            module.Hash = "20ABC611DC46670E1BC9FD2BC3A1E317";
            module.Size = 18508;
            ReadCRK(module, "17E3A1C32BFDC91B0E6746DC11C6AB20");
            _windowsModules.Add(module);
            #endregion

            #region Module1A615549A9CC44C4B3B3289864791D8F
            module = new WardenModule();
            module.Key = "8B1C78D2A405E3E41DD150B895596D34";
            module.Hash = "8F1D79649828B3B3C444CCA94955611A";
            module.Size = 18906;
            ReadCRK(module, "1A615549A9CC44C4B3B3289864791D8F");
            _windowsModules.Add(module);
            #endregion

            #region Module209B9B50221CC136C23453FE56D7559B
            module = new WardenModule();
            module.Key = "19427AB88BEE1165A8B9206A360B9347";
            module.Hash = "9B55D756FE5334C236C11C22509B9B20";
            module.Size = 18015;
            ReadCRK(module, "209B9B50221CC136C23453FE56D7559B");
            _windowsModules.Add(module);
            #endregion

            #region Module2296BF44D4AA8228F3EFCB93B629B904
            module = new WardenModule();
            module.Key = "611D4906A61CB6A3504F3067107D7B8E";
            module.Hash = "04B929B693CBEFF32882AAD444BF9622";
            module.Size = 18282;
            ReadCRK(module, "2296BF44D4AA8228F3EFCB93B629B904");
            _windowsModules.Add(module);
            #endregion

            #region Module232577E7E64BBE3D0B25E8217C168B1D
            module = new WardenModule();
            module.Key = "5207B569E9CD4FBDC508F5814EB5E34D";
            module.Hash = "1D8B167C21E8250B3DBE4BE6E7772523";
            module.Size = 17901;
            ReadCRK(module, "232577E7E64BBE3D0B25E8217C168B1D");
            _windowsModules.Add(module);
            #endregion

            #region Module2A3CAB971E8E08AA84E8876263A4CBAC
            module = new WardenModule();
            module.Key = "934F862BD55EFE44DCBAA0FA04359236";
            module.Hash = "ACCBA4636287E884AA088E1E97AB3C2A";
            module.Size = 18771;
            ReadCRK(module, "2A3CAB971E8E08AA84E8876263A4CBAC");
            _windowsModules.Add(module);
            #endregion

            #region Module2A7BD368FF3D0795B4DE7F823F487175
            module = new WardenModule();
            module.Key = "B329AF3DECB83855DF7530C9AB198197";
            module.Hash = "7571483F827FDEB495073DFF68D37B2A";
            module.Size = 18393;
            ReadCRK(module, "2A7BD368FF3D0795B4DE7F823F487175");
            _windowsModules.Add(module);
            #endregion

            #region Module2B1837AFD92A1BC289C7BD6F75D33209
            module = new WardenModule();
            module.Key = "7502F3F2059EBD2D4FBEED5E35BB059B";
            module.Hash = "0932D3756FBDC789C21B2AD9AF37182B";
            module.Size = 18638;
            ReadCRK(module, "2B1837AFD92A1BC289C7BD6F75D33209");
            _windowsModules.Add(module);
            #endregion

            #region Module2B734261337107DFEB822C97BA5154C7
            module = new WardenModule();
            module.Key = "FD93A9181C2D07FD654240F38353EE49";
            module.Hash = "C75451BA972C82EBDF0771336142732B";
            module.Size = 18460;
            ReadCRK(module, "2B734261337107DFEB822C97BA5154C7");
            _windowsModules.Add(module);
            #endregion

            #region Module2C0459958D7BF292DD317F66F8611446
            module = new WardenModule();
            module.Key = "38CCEFE8B8A4CE598488004E8E844894";
            module.Hash = "461461F8667F31DD92F27B8D9559042C";
            module.Size = 17555;
            ReadCRK(module, "2C0459958D7BF292DD317F66F8611446");
            _windowsModules.Add(module);
            #endregion

            #region Module2DAC5284B383377E207B474A42FC11E5
            module = new WardenModule();
            module.Key = "F320E2ED0DEC3D0CCE8490B2433C1490";
            module.Hash = "E511FC424A477B207E3783B38452AC2D";
            module.Size = 17935;
            ReadCRK(module, "2DAC5284B383377E207B474A42FC11E5");
            _windowsModules.Add(module);
            #endregion

            #region Module2E9FE85D05DF40D371EA874969E48F71
            module = new WardenModule();
            module.Key = "FFC39DFA1BCE0EE3A363918CB8026586";
            module.Hash = "718FE4694987EA71D340DF055DE89F2E";
            module.Size = 18436;
            ReadCRK(module, "2E9FE85D05DF40D371EA874969E48F71");
            _windowsModules.Add(module);
            #endregion

            #region Module32F1D6325EA66AFF53D464314470273A
            module = new WardenModule();
            module.Key = "B5B2E48295646EC7159A269084315D28";
            module.Hash = "3A2770443164D453FF6AA65E32D6F132";
            module.Size = 17548;
            ReadCRK(module, "32F1D6325EA66AFF53D464314470273A");
            _windowsModules.Add(module);
            #endregion

            #region Module3811652E944617A067519D4A10B2340E
            module = new WardenModule();
            module.Key = "89273AB058BBDEBC7E22FEE4938DE7E7";
            module.Hash = "0E34B2104A9D5167A01746942E651138";
            module.Size = 18082;
            ReadCRK(module, "3811652E944617A067519D4A10B2340E");
            _windowsModules.Add(module);
            #endregion

            #region Module398550DE1087C53FAF2ED2C2309C7650
            module = new WardenModule();
            module.Key = "77CB2D6AA270A5637CA36387EBEC3F18";
            module.Hash = "50769C30C2D22EAF3FC58710DE508539";
            module.Size = 18686;
            ReadCRK(module, "398550DE1087C53FAF2ED2C2309C7650");
            _windowsModules.Add(module);
            #endregion

            #region Module3E02C87EB2B3D5D29C5E9626E2B59AE6
            module = new WardenModule();
            module.Key = "EE9C22DF5759C08BF90CE34242581AE3";
            module.Hash = "E69AB5E226965E9CD2D5B3B27EC8023E";
            module.Size = 18561;
            ReadCRK(module, "3E02C87EB2B3D5D29C5E9626E2B59AE6");
            _windowsModules.Add(module);
            #endregion

            #region Module3FEB1D16292AE410651CD32A4BE50168
            module = new WardenModule();
            module.Key = "C8891E8975E4DA0D08FAF265EF318503";
            module.Hash = "6801E54B2AD31C6510E42A29161DEB3F";
            module.Size = 19729;
            ReadCRK(module, "3FEB1D16292AE410651CD32A4BE50168");
            _windowsModules.Add(module);
            #endregion

            #region Module4109957D7868F7874935C8876E0D2641
            module = new WardenModule();
            module.Key = "DDEA94D4E1F05BA1C498410FD93A0806";
            module.Hash = "41260D6E87C8354987F768787D950941";
            module.Size = 18284;
            ReadCRK(module, "4109957D7868F7874935C8876E0D2641");
            _windowsModules.Add(module);
            #endregion

            #region Module4446A51A42B226D160715CDB15639466
            module = new WardenModule();
            module.Key = "ECA246645B117D0F34EC0E609A74425C";
            module.Hash = "66946315DB5C7160D126B2421AA54644";
            module.Size = 18639;
            ReadCRK(module, "4446A51A42B226D160715CDB15639466");
            _windowsModules.Add(module);
            #endregion

            #region Module46DCC0B811CD2D7BB870A2F714CD2A61
            module = new WardenModule();
            module.Key = "F5507B577829E6B99C02DB0B36E23AAF";
            module.Hash = "612ACD14F7A270B87B2DCD11B8C0DC46";
            module.Size = 19228;
            ReadCRK(module, "46DCC0B811CD2D7BB870A2F714CD2A61");
            _windowsModules.Add(module);
            #endregion

            #region Module473AAAA196ADC192A88DBBB61FE5BD77
            module = new WardenModule();
            module.Key = "9DADCA4CCE288A3CBDF0898D44193BA6";
            module.Hash = "77BDE51FB6BB8DA892C1AD96A1AA3A47";
            module.Size = 19108;
            ReadCRK(module, "473AAAA196ADC192A88DBBB61FE5BD77");
            _windowsModules.Add(module);
            #endregion

            #region Module49FBD26F223BEEEE2E13A2C4FF13C5CB
            module = new WardenModule();
            module.Key = "A06F33184A06D65E2B8C3040ACCB6539";
            module.Hash = "CBC513FFC4A2132EEEEE3B226FD2FB49";
            module.Size = 19319;
            ReadCRK(module, "49FBD26F223BEEEE2E13A2C4FF13C5CB");
            _windowsModules.Add(module);
            #endregion

            #region Module54B8EC6A00878BBD8A0757ED144053AF
            module = new WardenModule();
            module.Key = "9FAC8409CC322CE50A0D68DEE4C687F7";
            module.Hash = "AF534014ED57078ABD8B87006AECB854";
            module.Size = 18903;
            ReadCRK(module, "54B8EC6A00878BBD8A0757ED144053AF");
            _windowsModules.Add(module);
            #endregion

            #region Module5D8CC046748EACAF6993C85E63276F69
            module = new WardenModule();
            module.Key = "A2942B9B1732F74E24F0B5799C3D89BF";
            module.Hash = "696F27635EC89369AFAC8E7446C08C5D";
            module.Size = 18888;
            ReadCRK(module, "5D8CC046748EACAF6993C85E63276F69");
            _windowsModules.Add(module);
            #endregion

            #region Module5E3502FDC9765331A64BAFD9E1B503B4
            module = new WardenModule();
            module.Key = "C03407FDDD6C1E63B19DAB274CB347F0";
            module.Hash = "B403B5E1D9AF4BA6315376C9FD02355E";
            module.Size = 17909;
            ReadCRK(module, "5E3502FDC9765331A64BAFD9E1B503B4");
            _windowsModules.Add(module);
            #endregion

            #region Module661B72C04BE8A90E3A37C98519AB587D
            module = new WardenModule();
            module.Key = "223731A73F9AE1FD30345784A922BAF6";
            module.Hash = "7D58AB1985C9373A0EA9E84BC0721B66";
            module.Size = 19284;
            ReadCRK(module, "661B72C04BE8A90E3A37C98519AB587D");
            _windowsModules.Add(module);
            #endregion

            #region Module6E4859DECF6FDBF0F98368B678A1DBC7
            module = new WardenModule();
            module.Key = "88B657102990F5748DD58926997B0840";
            module.Hash = "C7DBA178B66883F9F0DB6FCFDE59486E";
            module.Size = 17841;
            ReadCRK(module, "6E4859DECF6FDBF0F98368B678A1DBC7");
            _windowsModules.Add(module);
            #endregion

            #region Module6FAE26D61CE69C19FF7891D39F8D943D
            module = new WardenModule();
            module.Key = "1F98A52E2AA9AF59B846052212A7EBFC";
            module.Hash = "3D948D9FD39178FF199CE61CD626AE6F";
            module.Size = 19244;
            ReadCRK(module, "6FAE26D61CE69C19FF7891D39F8D943D");
            _windowsModules.Add(module);
            #endregion

            #region Module7281AE6C4CE00E414C22A7BBF0A52C45
            module = new WardenModule();
            module.Key = "4429F48EB41ED3A0D749135464B0AA77";
            module.Hash = "452CA5F0BBA7224C410EE04C6CAE8172";
            module.Size = 18780;
            ReadCRK(module, "7281AE6C4CE00E414C22A7BBF0A52C45");
            _windowsModules.Add(module);
            #endregion

            #region Module741A91F6F3C74C7B323DB5820EFBE5EA
            module = new WardenModule();
            module.Key = "C31CB736FFABF7ACF1AC6E8EE37B2275";
            module.Hash = "EAE5FB0E82B53D327B4CC7F3F6911A74";
            module.Size = 19182;
            ReadCRK(module, "741A91F6F3C74C7B323DB5820EFBE5EA");
            _windowsModules.Add(module);
            #endregion

            #region Module749ACAD77B0ADDB233657463B457EB40
            module = new WardenModule();
            module.Key = "456928A72E326E61DCB9AF679F4B4B6F";
            module.Hash = "40EB57B463746533B2DD0A7BD7CA9A74";
            module.Size = 17839;
            ReadCRK(module, "749ACAD77B0ADDB233657463B457EB40");
            _windowsModules.Add(module);
            #endregion

            #region Module79C0768D657977D697E10BAD956CCED1
            module = new WardenModule();
            module.Key = "F973C10FFE3E3C36BD773B0651BC25AE";
            module.Hash = "D1CE6C95AD0BE197D67779658D76C079";
            module.Size = 18756;
            ReadCRK(module, "79C0768D657977D697E10BAD956CCED1");
            _windowsModules.Add(module);

            // This module has a hardcoded CRK that's not in the file.
            WardenModule.ChallengeResponseKey crk = new WardenModule.ChallengeResponseKey();
            crk.seed = new byte[] { 0x4D, 0x80, 0x8D, 0x2C, 0x77, 0xD9, 0x05, 0xC4, 0x1A, 0x63, 0x80, 0xEC, 0x08, 0x58, 0x6A, 0xFE };
            crk.reply = new byte[] { 0x56, 0x8C, 0x05, 0x4C, 0x78, 0x1A, 0x97, 0x2A, 0x60, 0x37, 0xA2, 0x29, 0x0C, 0x22, 0xB5, 0x25, 0x71, 0xA0, 0x6F, 0x4E };
            crk.clientKey = new byte[] { 0x7F, 0x96, 0xEE, 0xFD, 0xA5, 0xB6, 0x3D, 0x20, 0xA4, 0xDF, 0x8E, 0x00, 0xCB, 0xF4, 0x83, 0x04 };
            crk.serverKey = new byte[] { 0xC2, 0xB7, 0xAD, 0xED, 0xFC, 0xCC, 0xA9, 0xC2, 0xBF, 0xB3, 0xF8, 0x56, 0x02, 0xBA, 0x80, 0x9B };
            module.CRK.Add(crk);
            #endregion

            #region Module7C4ABC97B86494A2D91820785F3A1C87
            module = new WardenModule();
            module.Key = "B3D57D9124FD77457206E489482D0B0D";
            module.Hash = "871C3A5F782018D9A29464B897BC4A7C";
            module.Size = 18356;
            ReadCRK(module, "7C4ABC97B86494A2D91820785F3A1C87");
            _windowsModules.Add(module);
            #endregion

            #region Module7D6E324002879DA1E6CF32E82EE554F1
            module = new WardenModule();
            module.Key = "21DC2C462EB4BE74274475D6C747D0C0";
            module.Hash = "F154E52EE832CFE6A19D870240326E7D";
            module.Size = 17140;
            ReadCRK(module, "7D6E324002879DA1E6CF32E82EE554F1");
            _windowsModules.Add(module);
            #endregion

            #region Module82CD579C7256315676D770FD89C6F322
            module = new WardenModule();
            module.Key = "62E6F86869EC7048F423C90434F328EC";
            module.Hash = "22F3C689FD70D776563156729C57CD82";
            module.Size = 18140;
            ReadCRK(module, "82CD579C7256315676D770FD89C6F322");
            _windowsModules.Add(module);
            #endregion

            #region Module841EF47866310AE3D26A3D8546A4CD0D
            module = new WardenModule();
            module.Key = "A839479C34A99053067260297ED90B2F";
            module.Hash = "0DCDA446853D6AD2E30A316678F41E84";
            module.Size = 18350;
            ReadCRK(module, "841EF47866310AE3D26A3D8546A4CD0D");
            _windowsModules.Add(module);
            #endregion

            #region Module85F90209810FD8D63A682A35060D0AD6
            module = new WardenModule();
            module.Key = "4B5FA5B8512B53E39EFB2D0D6495FA45";
            module.Hash = "D60A0D06352A683AD6D80F810902F985";
            module.Size = 18731;
            ReadCRK(module, "85F90209810FD8D63A682A35060D0AD6");
            _windowsModules.Add(module);
            #endregion

            #region Module86619C50D7DFEDE72113E4F37642A6F0
            module = new WardenModule();
            module.Key = "83AA8BA01177D9BFF2A91A78060AED52";
            module.Hash = "F0A64276F3E41321E7EDDFD7509C6186";
            module.Size = 18165;
            ReadCRK(module, "86619C50D7DFEDE72113E4F37642A6F0");
            _windowsModules.Add(module);
            #endregion

            #region Module8AF8D377B87E29F6F28AFCCBA031BA5C
            module = new WardenModule();
            module.Key = "8B32DF32E8DE0475C09894F709AA2816";
            module.Hash = "5CBA31A0CBFC8AF2F6297EB877D3F88A";
            module.Size = 18478;
            ReadCRK(module, "8AF8D377B87E29F6F28AFCCBA031BA5C");
            _windowsModules.Add(module);
            #endregion

            #region Module902780794AC820E1A97E02065B4B5EF0
            module = new WardenModule();
            module.Key = "816ED78CFDE014A666CCD90A58D724ED";
            module.Hash = "F05E4B5B06027EA9E120C84A79802790";
            module.Size = 19445;
            ReadCRK(module, "902780794AC820E1A97E02065B4B5EF0");
            _windowsModules.Add(module);
            #endregion

            #region Module952860B1F701E391C38995DEE22D28FF
            module = new WardenModule();
            module.Key = "8A12C89DD32CEFBF30938FEDFE1B5903";
            module.Hash = "FF282DE2DE9589C391E301F7B1602895";
            module.Size = 17268;
            ReadCRK(module, "952860B1F701E391C38995DEE22D28FF");
            _windowsModules.Add(module);
            #endregion

            #region Module9543C454718A361927B91107654096AF
            module = new WardenModule();
            module.Key = "14B73875669D4CBD12849F64B8A8F6C8";
            module.Hash = "AF9640650711B92719368A7154C44395";
            module.Size = 19109;
            ReadCRK(module, "9543C454718A361927B91107654096AF");
            _windowsModules.Add(module);
            #endregion

            #region Module959162ED696E469673C96CFDEC0EFFA6
            module = new WardenModule();
            module.Key = "6B106E5DEC177FFB474598BBE3774F65";
            module.Hash = "A6FF0EECFD6CC97396466E69ED629195";
            module.Size = 18298;
            ReadCRK(module, "959162ED696E469673C96CFDEC0EFFA6");
            _windowsModules.Add(module);
            #endregion

            #region Module9780C147565BECD3561163C4E68813C7
            module = new WardenModule();
            module.Key = "E760AF7C055876DD9B157688A1092DCD";
            module.Hash = "C71388E6C4631156D3EC5B5647C18097";
            module.Size = 18258;
            ReadCRK(module, "9780C147565BECD3561163C4E68813C7");
            _windowsModules.Add(module);
            #endregion

            #region Module9A95D19959AA88542116BE3639C0EB0F
            module = new WardenModule();
            module.Key = "4C7AABC206B7203642A08951B5977367";
            module.Hash = "0FEBC03936BE16215488AA5999D1959A";
            module.Size = 18156;
            ReadCRK(module, "9A95D19959AA88542116BE3639C0EB0F");
            _windowsModules.Add(module);
            #endregion

            #region Module9B7BFA6B0A0988569898687E9BDA9111
            module = new WardenModule();
            module.Key = "608C3F9105002EB3974B6BC423FF51FC";
            module.Hash = "1191DA9B7E6898985688090A6BFA7B9B";
            module.Size = 16905;
            ReadCRK(module, "9B7BFA6B0A0988569898687E9BDA9111");
            _windowsModules.Add(module);
            #endregion

            #region ModuleA56FD0B9F9EF3203AA96A0F3CA5DF297
            module = new WardenModule();
            module.Key = "5BB7367F30B6B9C79E584EC4711E1F3D";
            module.Hash = "97F25DCAF3A096AA0332EFF9B9D06FA5";
            module.Size = 19166;
            ReadCRK(module, "A56FD0B9F9EF3203AA96A0F3CA5DF297");
            _windowsModules.Add(module);
            #endregion

            #region ModuleA57F9069AFBA7DCF61973148B8832FD2
            module = new WardenModule();
            module.Key = "E5F6A9EA9245DFE93EE5B6E3216BE8BA";
            module.Hash = "D22F83B848319761CF7DBAAF69907FA5";
            module.Size = 19212;
            ReadCRK(module, "A57F9069AFBA7DCF61973148B8832FD2");
            _windowsModules.Add(module);
            #endregion

            #region ModuleA5E7CA0E9A4F3DE05971712DBD2A1A65
            module = new WardenModule();
            module.Key = "E2F7CB9BC5534D2F84D957C0D4CD574B";
            module.Hash = "651A2ABD2D717159E03D4F9A0ECAE7A5";
            module.Size = 17240;
            ReadCRK(module, "A5E7CA0E9A4F3DE05971712DBD2A1A65");
            _windowsModules.Add(module);
            #endregion

            #region ModuleA87D8ADB42EAF6351BAC643809D4ACDB
            module = new WardenModule();
            module.Key = "B6A5E2E81965DD6B61B3D6FA37BAA653";
            module.Hash = "DBACD4093864AC1B35F6EA42DB8A7DA8";
            module.Size = 17582;
            ReadCRK(module, "A87D8ADB42EAF6351BAC643809D4ACDB");
            _windowsModules.Add(module);
            #endregion

            #region ModuleB50EA976A227C2834421DA26F7D4A087
            module = new WardenModule();
            module.Key = "DD6A25666F038E36E8092D1855B4CC09";
            module.Hash = "87A0D4F726DA214483C227A276A90EB5";
            module.Size = 18638;
            ReadCRK(module, "B50EA976A227C2834421DA26F7D4A087");
            _windowsModules.Add(module);
            #endregion

            #region ModuleBA877D8E62E30E3373505709FCE6DDCB
            module = new WardenModule();
            module.Key = "DA234FB55A6C84FE6B38823D45E0B911";
            module.Hash = "CBDDE6FC09575073330EE3628E7D87BA";
            module.Size = 17066;
            ReadCRK(module, "BA877D8E62E30E3373505709FCE6DDCB");
            _windowsModules.Add(module);
            #endregion

            #region ModuleBD38DD63ABAD762375CEE894C4A353A2
            module = new WardenModule();
            module.Key = "6C73DA4CA5068D01FAD9B013E89FB6CB";
            module.Hash = "A253A3C494E8CE752376ADAB63DD38BD";
            module.Size = 18605;
            ReadCRK(module, "BD38DD63ABAD762375CEE894C4A353A2");
            _windowsModules.Add(module);
            #endregion

            #region ModuleC128B52AD08980F905A2FCD5FF7424D1
            module = new WardenModule();
            module.Key = "AC2B161497F5515FD48C5E97F31C6DD2";
            module.Hash = "D12474FFD5FCA205F98089D02AB528C1";
            module.Size = 17781;
            ReadCRK(module, "C128B52AD08980F905A2FCD5FF7424D1");
            _windowsModules.Add(module);
            #endregion

            #region ModuleCB9E43D692620E7B698C5CE085163E6E
            module = new WardenModule();
            module.Key = "7BE97036A397978B4235E476DA195E06";
            module.Hash = "6E3E1685E05C8C697B0E6292D6439ECB";
            module.Size = 18575;
            ReadCRK(module, "CB9E43D692620E7B698C5CE085163E6E");
            _windowsModules.Add(module);
            #endregion

            #region ModuleCBCAC02FAC8C1CE60EA1C31562D4C0BE
            module = new WardenModule();
            module.Key = "69AE5F13D8072BF4604D300508C15F8F";
            module.Hash = "BEC0D46215C3A10EE61C8CAC2FC0CACB";
            module.Size = 19587;
            ReadCRK(module, "CBCAC02FAC8C1CE60EA1C31562D4C0BE");
            _windowsModules.Add(module);
            #endregion

            #region ModuleCDD39A8A42C6430510A14DF75CCD6088
            module = new WardenModule();
            module.Key = "2F4C331AA349DCF87A1E146592A9E88E";
            module.Hash = "8860CD5CF74DA1100543C6428A9AD3CD";
            module.Size = 17921;
            ReadCRK(module, "CDD39A8A42C6430510A14DF75CCD6088");
            _windowsModules.Add(module);
            #endregion

            #region ModuleCE4F1267E8DFAB39F015BB5D8EE0F2F7
            module = new WardenModule();
            module.Key = "2380841BA8CB13383BFA7684DCA1EB4B";
            module.Hash = "F7F2E08E5DBB15F039ABDFE867124FCE";
            module.Size = 18402;
            ReadCRK(module, "CE4F1267E8DFAB39F015BB5D8EE0F2F7");
            _windowsModules.Add(module);
            #endregion

            #region ModuleD0F75B799F47CC69CC826778CF4630B5
            module = new WardenModule();
            module.Key = "AD6EA7271BA6A6B8417FFD0432FFBF7B";
            module.Hash = "B53046CF786782CC69CC479F795BF7D0";
            module.Size = 18743;
            ReadCRK(module, "D0F75B799F47CC69CC826778CF4630B5");
            _windowsModules.Add(module);
            #endregion

            #region ModuleDA3BF29EB72099327FDFA6ED7322C35E
            module = new WardenModule();
            module.Key = "FD9DD8ADC4D9D1C122DB6F4FDEDF1CAF";
            module.Hash = "5EC32273EDA6DF7F329920B79EF23BDA";
            module.Size = 18764;
            ReadCRK(module, "DA3BF29EB72099327FDFA6ED7322C35E");
            _windowsModules.Add(module);
            #endregion

            #region ModuleDE240190C1446E66A2A51A19804356C7
            module = new WardenModule();
            module.Key = "A8DE3A339760E211743D6F425D1D29DE";
            module.Hash = "C7564380191AA5A2666E44C1900124DE";
            module.Size = 18637;
            ReadCRK(module, "DE240190C1446E66A2A51A19804356C7");
            _windowsModules.Add(module);
            #endregion

            #region ModuleDE82F1BEC723F8623E6FA8E32C52FFFC
            module = new WardenModule();
            module.Key = "E314ED52E9A84E20E400AA8B94FE68D9";
            module.Hash = "FCFF522CE3A86F3E62F823C7BEF182DE";
            module.Size = 18458;
            ReadCRK(module, "DE82F1BEC723F8623E6FA8E32C52FFFC");
            _windowsModules.Add(module);
            #endregion

            #region ModuleE191991EC6CB175A213B124019B2FEB0
            module = new WardenModule();
            module.Key = "5D38A2DD3D24F1E33C5EEB075FB5B476";
            module.Hash = "B0FEB21940123B215A17CBC61E9991E1";
            module.Size = 18353;
            ReadCRK(module, "E191991EC6CB175A213B124019B2FEB0");
            _windowsModules.Add(module);
            #endregion

            #region ModuleE348326FA04D9CD237FCDA4B473D97B0
            module = new WardenModule();
            module.Key = "F92BC33E1F4026D53A632E7A183F7FEF";
            module.Hash = "B0973D474BDAFC37D29C4DA06F3248E3";
            module.Size = 19166;
            ReadCRK(module, "E348326FA04D9CD237FCDA4B473D97B0");
            _windowsModules.Add(module);
            #endregion

            #region ModuleED4272452F70779CC12079C155812E0A
            module = new WardenModule();
            module.Key = "6E9992FB625011CC38FDAEEAD1A9A9EC";
            module.Hash = "0A2E8155C17920C19C77702F457242ED";
            module.Size = 18119;
            ReadCRK(module, "ED4272452F70779CC12079C155812E0A");
            _windowsModules.Add(module);
            #endregion

            #region ModuleFA96808E0F01F5B2B3B88C66466929C6
            module = new WardenModule();
            module.Key = "6AC4AAECD69FD907C2908F8B9E5411B4";
            module.Hash = "C6296946668CB8B3B2F5010F8E8096FA";
            module.Size = 18265;
            ReadCRK(module, "FA96808E0F01F5B2B3B88C66466929C6");
            _windowsModules.Add(module);
            #endregion

            #region ModuleFC6560DAA366D845884B71CD15ED64E3
            module = new WardenModule();
            module.Key = "94408FE3DBE2E76BFF17AC1773973725";
            module.Hash = "E364ED15CD714B8845D866A3DA6065FC";
            module.Size = 18833;
            ReadCRK(module, "FC6560DAA366D845884B71CD15ED64E3");
            _windowsModules.Add(module);
            #endregion

            CheckWinModulesValidity();
        }

        void InitializeWardenMacModules()
        {
            WardenModule module;

            #region Module0DBBF209A27B1E279A9FEC5C168A15F7
            module = new WardenModule();
            module.Key = "0ADC51497796D02DD4B456240127275B";
            module.Hash = "F7158A165CEC9F9A271E7BA209F2BB0D";
            module.Size = 9318;
            ReadCRK(module, "0DBBF209A27B1E279A9FEC5C168A15F7");
            _macModules.Add(module);

            // This module has a hardcoded CRK that's not in the file.
            WardenModule.ChallengeResponseKey crk = new WardenModule.ChallengeResponseKey();
            crk.seed = new byte[] { 0x4D, 0x80, 0x8D, 0x2C, 0x77, 0xD9, 0x05, 0xC4, 0x1A, 0x63, 0x80, 0xEC, 0x08, 0x58, 0x6A, 0xFE };
            crk.reply = new byte[] { 29, 69, 28, 211, 100, 143, 160, 30, 175, 194, 76, 200, 12, 25, 54, 169, 25, 164, 124, 182 };
            crk.clientKey = new byte[] { 162, 62, 32, 242, 53, 148, 4, 143, 60, 162, 177, 241, 104, 248, 165, 31 };
            crk.serverKey = new byte[] { 77, 128, 141, 44, 243, 78, 3, 90, 94, 225, 226, 246, 72, 29, 167, 74 };
            module.CRK.Add(crk);
            #endregion
        }

        void CheckWinModulesValidity()
        {
            foreach (var module in _windowsModules)
            {
                if (module.MemoryRead == 0)
                    Log.Print(LogType.Debug, $"Module {module.Hash} is missing MemoryRead address!");

                if (module.PageScanCheck == 0)
                    Log.Print(LogType.Debug, $"Module {module.Hash} is missing PageScanCheck address!");

                for (int i = 0; i < module.Opcodes.Length; ++i)
                {
                    if (module.Opcodes[i] == 0)
                        Log.Print(LogType.Debug, $"Module {module.Hash} has zero opcode value for {(WindowsScanType)i}!");

                    for (int j = i +1; j < module.Opcodes.Length; ++j)
                    {
                        if (module.Opcodes[i] == module.Opcodes[j])
                            Log.Print(LogType.Debug, $"Module {module.Hash} has duplicate opcode values for {(WindowsScanType)i} and {(WindowsScanType)j}!");
                    }
                }

                if (module.CRK.Count == 0)
                    Log.Print(LogType.Debug, $"Module {module.Hash} is missing CRK data!");
            }
        }

        void HandleModuleUse(ByteBuffer buffer)
        {
            byte[] moduleHash = buffer.ReadBytes(16);
            byte[] moduleKey = buffer.ReadBytes(16);
            uint moduleSize = buffer.ReadUInt32();

            Log.Print(LogType.Debug, $"Module Hash {moduleHash.ToHexString()}");
            Log.Print(LogType.Debug, $"Module Key {moduleKey.ToHexString()}");
            Log.Print(LogType.Debug, $"Module Size {moduleSize}");

            List<WardenModule> modulesList;
            if (Settings.ReportedOS.Equals("Win"))
                modulesList = _windowsModules;
            else
                modulesList = _macModules;

            foreach (WardenModule module in modulesList)
            {
                if (module.Hash == moduleHash.ToHexString() ||
                    module.Key == moduleKey.ToHexString() ||
                    module.Size == moduleSize)
                {
                    _module = module;
                    break;
                }
            }

            if (_module == null)
            {
                Log.Print(LogType.Error, $"Server uses different warden module!");
                return;
            }
            
            ByteBuffer reply = new ByteBuffer();
            reply.WriteUInt8((byte)WardenCMSG.MODULE_OK);
            SendWardenPacket(reply);
        }

        void HandleHashRequest(ByteBuffer buffer)
        {
            byte[] seed = buffer.ReadBytes(16);

            Log.Print(LogType.Debug, $"CRK Seed {seed.ToHexString()}");

            foreach (var crk in _module.CRK)
            {
                if (crk.seed.ToHexString() == seed.ToHexString())
                {
                    ByteBuffer reply = new ByteBuffer();
                    reply.WriteUInt8((byte)WardenCMSG.HASH_RESULT);
                    reply.WriteBytes(crk.reply);
                    SendWardenPacket(reply);

                    _inputCrypto = new ARC4(crk.clientKey);
                    _outputCrypto = new ARC4(crk.serverKey);
                    _xor = crk.clientKey[0];
                    _crk = crk;

                    return;
                }
            }

            string info = "Module Hash: " + _module.Hash + Environment.NewLine +
                          "Module Key: " + _module.Key + Environment.NewLine +
                          "CRK: " + seed.ToHexString();
            File.WriteAllText("crk.txt", info);
            Log.Print(LogType.Error, $"Unknown CRK seed!" + Environment.NewLine + info);
        }

        uint BuildChecksum(byte[] data)
        {
            using (System.Security.Cryptography.SHA1Managed sha1 = new System.Security.Cryptography.SHA1Managed())
            {
                byte[] hash = sha1.ComputeHash(data);

                uint checksum = 0;

                for (int i = 0; i < 20 / 4; ++i)
                    checksum ^= BitConverter.ToUInt32(hash, i * 4);

                return checksum;
            }
        }

        void HandleModuleInitialize(ByteBuffer buffer)
        {
            ushort length = buffer.ReadUInt16();
            uint checksum = buffer.ReadUInt32();
            byte[] copy = buffer.ReadBytes(length);

            uint expectedChecksum = BuildChecksum(copy);
            if (checksum != expectedChecksum)
            {
                Log.Print(LogType.Error, $"Received wrong checksum in MODULE_INITIALIZE packet. (Expected: {expectedChecksum}, Received: {checksum})");
                return;
            }

            buffer = new ByteBuffer(copy);

            byte a = buffer.ReadUInt8();
            byte b = buffer.ReadUInt8();
            
            if (a == 4 && b == 0) // Lua Init
            {
                Log.Print(LogType.Debug, $"Received Lua Init.");

                byte moduleLength = buffer.ReadUInt8();
                string module = buffer.ReadString(moduleLength);
                uint offset = buffer.ReadUInt32();
                bool fastcall = buffer.ReadBool();

                if (moduleLength != 0 || offset != _scriptedOffsets.GetText || fastcall)
                {
                    Log.Print(LogType.Error, $"Unexpected data in Lua Init packet. (Module: \"{module}\", Fastcall: {fastcall}, Offset: {offset})");
                }
            }
            else if (a == 1 && b == 0) // File Init
            {
                Log.Print(LogType.Debug, $"Received File Init.");

                byte asyncParam = buffer.ReadUInt8();
                byte moduleLength = buffer.ReadUInt8();
                string module = buffer.ReadString(moduleLength);
                uint openOffset = buffer.ReadUInt32();
                uint sizeOffset = buffer.ReadUInt32();
                uint readOffset = buffer.ReadUInt32();
                uint closeOffset = buffer.ReadUInt32();

                if (moduleLength != 0 || asyncParam != 2 ||
                    openOffset != _scriptedOffsets.Open ||
                    sizeOffset != _scriptedOffsets.Size ||
                    readOffset != _scriptedOffsets.Read ||
                    closeOffset != _scriptedOffsets.Close)
                {
                    Log.Print(LogType.Error, $"Unexpected data in File Init packet. (Module: \"{module}\", AsyncParam: {asyncParam}, OpenOffset: {openOffset}, SizeOffset: {sizeOffset}, ReadOffset: {readOffset}, CloseOffset: {closeOffset})");
                }
            }
            else if (a == 0 && b == 1) // Timing Init
            {
                Log.Print(LogType.Debug, $"Received Timing Init.");

                byte moduleLength = buffer.ReadUInt8();
                string module = buffer.ReadString(moduleLength);
                uint offset = buffer.ReadUInt32();
                bool set = buffer.ReadBool();

                if (moduleLength != 0 || !set || offset != _scriptedOffsets.TickCount)
                {
                    Log.Print(LogType.Error, $"Unexpected data in Timing Init packet. (Module: \"{module}\", Set: {set}, Offset: {offset})");
                }
            }
            else
            {
                Log.Print(LogType.Error, $"Received unknown values in MODULE_INITIALIZE packet. (a: {a}, b: {b})");
            }
        }

        // fixed offsets for classic client(s):
        struct ScriptedScanOffsets
        {
            // LuaScan
            public uint GetText;

            // FileHashScan
            public uint Open;
            public uint Size;
            public uint Read;
            public uint Close;

            // TimeScan
            public uint TickCount;

            // CWorld::enables memory scan
            public uint WorldEnables;

            // LastHardwareAction memory scan (CSimpleTop::m_eventTime)
            public uint LastHardwareAction;

            // EndScene memory scan
            public uint g_theGxDevicePtr;
            public uint g_gxDevicePtr_OfsApiKind;
            public uint OfsDevice2;
            public uint OfsDevice3;
            public uint OfsDevice4;

            // Warden memory scan
            public uint WardenModule;
            public uint OfsWardenSysInfo;
            public uint OfsWardenWinSysInfo;

            // Click to move
            public uint ClickToMovePosition;

            // Used by Felmyst
            public uint ActivePlayerPtr;
            public uint ActivePlayerCurrentSpeed;
            public uint ActivePlayerWalkSpeed;
            public uint ActivePlayerRunSpeed;
            public uint ActivePlayerRunBackSpeed;
            public uint ActivePlayerSwimSpeed;
            public uint ActivePlayerSwimBackSpeed;
            public uint ActivePlayerFlightSpeed;
            public uint ActivePlayerFlightBackSpeed;
            public uint ActivePlayerTurnSpeed;
            public uint ActivePlayerUnkByte;
            public uint ClickToMoveInProgress;
            public uint LoadedAddonsCount;
            public uint LoadedAddonNamesArrayPtr;
        };

        ScriptedScanOffsets _scriptedOffsets;

        struct LoadedAddonData
        {
            public uint Pointer;
            public byte[] Data;
        }

        struct ScriptedScanAnswers
        {
            public uint WardenAddress;
            public uint EndSceneAddress;
            public uint EndSceneAddress2;
            public uint EndSceneAddress3;
            public uint EndSceneAddress4;
            public uint SysInfoAddress;
            public uint WorldEnablesValue;
            public byte[] EndSceneHook;
            public uint ActivePlayerAddress;
            public uint ClickToMoveInProgress;
            public uint LoadedAddonNamesArrayPtr;
            public LoadedAddonData[] LoadedAddons;
        }

        ScriptedScanAnswers _scriptedAnswers;

        void InitializeWardenWinScriptedScans()
        {
            if (LegacyVersion.Build == ClientVersionBuild.V1_12_1_5875)
            {
                // LuaScan
                _scriptedOffsets.GetText = 0x303BF0;

                // FileHashScan
                _scriptedOffsets.Open = 0x2477A0;
                _scriptedOffsets.Size = 0x2487F0;
                _scriptedOffsets.Read = 0x248460;
                _scriptedOffsets.Close = 0x253900;

                // TimeScan
                _scriptedOffsets.TickCount = 0x2C010;

                // CWorld::enables memory scan
                _scriptedOffsets.WorldEnables = 0xC7B2A4;

                // LastHardwareAction memory scan (CSimpleTop::m_eventTime)
                _scriptedOffsets.LastHardwareAction = 0xCF0BC8;

                // EndScene memory scan
                _scriptedOffsets.g_theGxDevicePtr = 0xC0ED38;
                _scriptedOffsets.g_gxDevicePtr_OfsApiKind = 0x1FC;
                _scriptedOffsets.OfsDevice2 = 0x38A8;
                _scriptedOffsets.OfsDevice3 = 0x0;
                _scriptedOffsets.OfsDevice4 = 0xA8;

                // Warden memory scan
                _scriptedOffsets.WardenModule = 0xCE897C;
                _scriptedOffsets.OfsWardenSysInfo = 0x228;
                _scriptedOffsets.OfsWardenWinSysInfo = 0x08;

                // Click to move
                _scriptedOffsets.ClickToMovePosition = 0xC4D890;

                // Answers to scripted scans
                _scriptedAnswers.WardenAddress = 309864456;
                _scriptedAnswers.EndSceneAddress = 110460936;
                _scriptedAnswers.EndSceneAddress2 = 121957536;
                _scriptedAnswers.EndSceneAddress3 = 121969212;
                _scriptedAnswers.EndSceneAddress4 = 1816733599;
                _scriptedAnswers.SysInfoAddress = 309851016;
                _scriptedAnswers.WorldEnablesValue = 2677084023;
                _scriptedAnswers.EndSceneHook = new byte[] { 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xFC, 0xAD, 0x60, 0x6C, 0x64, 0xA1, 0x00, 0x00 };
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V1_12_2_6005)
            {
                // LuaScan
                _scriptedOffsets.GetText = 0x303C20;

                // FileHashScan
                _scriptedOffsets.Open = 0x2477A0;
                _scriptedOffsets.Size = 0x2487F0;
                _scriptedOffsets.Read = 0x248460;
                _scriptedOffsets.Close = 0x253900;

                // TimeScan
                _scriptedOffsets.TickCount = 0x2C010;

                // CWorld::enables memory scan
                _scriptedOffsets.WorldEnables = 0xC7B2A4;

                // LastHardwareAction memory scan (CSimpleTop::m_eventTime)
                _scriptedOffsets.LastHardwareAction = 0xCF0BC8;

                // EndScene memory scan
                _scriptedOffsets.g_theGxDevicePtr = 0xC0ED38;
                _scriptedOffsets.g_gxDevicePtr_OfsApiKind = 0x1FC;
                _scriptedOffsets.OfsDevice2 = 0x38A8;
                _scriptedOffsets.OfsDevice3 = 0x0;
                _scriptedOffsets.OfsDevice4 = 0xA8;

                // Warden memory scan
                _scriptedOffsets.WardenModule = 0xCE897C;
                _scriptedOffsets.OfsWardenSysInfo = 0x228;
                _scriptedOffsets.OfsWardenWinSysInfo = 0x08;

                // Click to move
                _scriptedOffsets.ClickToMovePosition = 0xC4D890;

                // Answers to scripted scans
                _scriptedAnswers.WardenAddress = 214059016;
                _scriptedAnswers.EndSceneAddress = 49938440;
                _scriptedAnswers.EndSceneAddress2 = 86024256;
                _scriptedAnswers.EndSceneAddress3 = 86035932;
                _scriptedAnswers.EndSceneAddress4 = 1772562335;
                _scriptedAnswers.SysInfoAddress = 210673416;
                _scriptedAnswers.WorldEnablesValue = 529600375;
                _scriptedAnswers.EndSceneHook = new byte[] { 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xFC, 0xAD, 0xBE, 0x69, 0x64, 0xA1, 0x00, 0x00 };
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V1_12_3_6141)
            {
                // LuaScan
                _scriptedOffsets.GetText = 0x305FC0;

                // FileHashScan
                _scriptedOffsets.Open = 0x249B40;
                _scriptedOffsets.Size = 0x24AB90;
                _scriptedOffsets.Read = 0x24A800;
                _scriptedOffsets.Close = 0x255CA0;

                // TimeScan
                _scriptedOffsets.TickCount = 0x2C010;

                // CWorld::enables memory scan
                _scriptedOffsets.WorldEnables = 0xC7F9C4;

                // LastHardwareAction memory scan (CSimpleTop::m_eventTime)
                _scriptedOffsets.LastHardwareAction = 0xCF52E8;

                // EndScene memory scan
                _scriptedOffsets.g_theGxDevicePtr = 0xC133E0;
                _scriptedOffsets.g_gxDevicePtr_OfsApiKind = 0x1FC;
                _scriptedOffsets.OfsDevice2 = 0x38A8;
                _scriptedOffsets.OfsDevice3 = 0x0;
                _scriptedOffsets.OfsDevice4 = 0xA8;

                // Warden memory scan
                _scriptedOffsets.WardenModule = 0xCED09C;
                _scriptedOffsets.OfsWardenSysInfo = 0x228;
                _scriptedOffsets.OfsWardenWinSysInfo = 0x08;

                // Click to move
                _scriptedOffsets.ClickToMovePosition = 0xC51FB0;

                // Answers to scripted scans
                _scriptedAnswers.WardenAddress = 229359624;
                _scriptedAnswers.EndSceneAddress = 48398344;
                _scriptedAnswers.EndSceneAddress2 = 84975680;
                _scriptedAnswers.EndSceneAddress3 = 84987356;
                _scriptedAnswers.EndSceneAddress4 = 1772562335;
                _scriptedAnswers.SysInfoAddress = 188818568;
                _scriptedAnswers.WorldEnablesValue = 529600375;
                _scriptedAnswers.EndSceneHook = new byte[] { 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xFC, 0xAD, 0xBE, 0x69, 0x64, 0xA1, 0x00, 0x00 };
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V2_4_3_8606)
            {
                // LuaScan
                _scriptedOffsets.GetText = 0x307200;

                // FileHashScan
                _scriptedOffsets.Open = 0x257970;
                _scriptedOffsets.Size = 0x254080;
                _scriptedOffsets.Read = 0x254E00;
                _scriptedOffsets.Close = 0x255290;

                // TimeScan
                _scriptedOffsets.TickCount = 0x349850;

                // CWorld::enables memory scan
                _scriptedOffsets.WorldEnables = 0xDA4510;

                // LastHardwareAction memory scan (CSimpleTop::m_eventTime)
                _scriptedOffsets.LastHardwareAction = 0xBE10FC;

                // EndScene memory scan
                _scriptedOffsets.g_theGxDevicePtr = 0xD2A15C;
                _scriptedOffsets.g_gxDevicePtr_OfsApiKind = 0x1FC;
                _scriptedOffsets.OfsDevice2 = 0x3864;
                _scriptedOffsets.OfsDevice3 = 0x0;
                _scriptedOffsets.OfsDevice4 = 0xA8;

                // Warden memory scan
                _scriptedOffsets.WardenModule = 0xE118D8;
                _scriptedOffsets.OfsWardenSysInfo = 0x228;
                _scriptedOffsets.OfsWardenWinSysInfo = 0x08;

                // Click to move
                _scriptedOffsets.ClickToMovePosition = 0xD68A18;

                // Active Player Ptr
                _scriptedOffsets.ActivePlayerPtr = 0xE29D28;
                _scriptedOffsets.ClickToMoveInProgress = 0xD689BC;
                _scriptedOffsets.LoadedAddonsCount = 0xCF31D8;
                _scriptedOffsets.LoadedAddonNamesArrayPtr = 0xCF31DC;

                // Answers to scripted scans
                _scriptedAnswers.WardenAddress = 320806920;
                _scriptedAnswers.EndSceneAddress = 50167816;
                _scriptedAnswers.EndSceneAddress2 = 91926336;
                _scriptedAnswers.EndSceneAddress3 = 91938012;
                _scriptedAnswers.EndSceneAddress4 = 1858545567;
                _scriptedAnswers.SysInfoAddress = 320021896;
                _scriptedAnswers.WorldEnablesValue = 386944887;
                _scriptedAnswers.EndSceneHook = new byte[] { 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xFC, 0xAD, 0xDE, 0x6E, 0x64, 0xA1, 0x00, 0x00 };

                // Used on Felmyst
                _scriptedAnswers.ActivePlayerAddress = 551157768;
                _scriptedOffsets.ActivePlayerCurrentSpeed = _scriptedAnswers.ActivePlayerAddress + 3176;
                _scriptedOffsets.ActivePlayerWalkSpeed = _scriptedAnswers.ActivePlayerAddress + 3180;
                _scriptedOffsets.ActivePlayerRunSpeed = _scriptedAnswers.ActivePlayerAddress + 3184;
                _scriptedOffsets.ActivePlayerRunBackSpeed = _scriptedAnswers.ActivePlayerAddress + 3188;
                _scriptedOffsets.ActivePlayerSwimSpeed = _scriptedAnswers.ActivePlayerAddress + 3192;
                _scriptedOffsets.ActivePlayerSwimBackSpeed = _scriptedAnswers.ActivePlayerAddress + 3196;
                _scriptedOffsets.ActivePlayerFlightSpeed = _scriptedAnswers.ActivePlayerAddress + 3200;
                _scriptedOffsets.ActivePlayerFlightBackSpeed = _scriptedAnswers.ActivePlayerAddress + 3204;
                _scriptedOffsets.ActivePlayerTurnSpeed = _scriptedAnswers.ActivePlayerAddress + 3208;
                _scriptedOffsets.ActivePlayerUnkByte = _scriptedAnswers.ActivePlayerAddress + 15048;
                _scriptedAnswers.ClickToMoveInProgress = 13;
                _scriptedAnswers.LoadedAddonNamesArrayPtr = 263678728;
                _scriptedAnswers.LoadedAddons = new LoadedAddonData[20];
                _scriptedAnswers.LoadedAddons[0].Pointer = 263566152;
                _scriptedAnswers.LoadedAddons[1].Pointer = 263571816;
                _scriptedAnswers.LoadedAddons[2].Pointer = 263574536;
                _scriptedAnswers.LoadedAddons[3].Pointer = 263570472;
                _scriptedAnswers.LoadedAddons[4].Pointer = 263577256;
                _scriptedAnswers.LoadedAddons[5].Pointer = 263578344;
                _scriptedAnswers.LoadedAddons[6].Pointer = 263579464;
                _scriptedAnswers.LoadedAddons[7].Pointer = 263580584;
                _scriptedAnswers.LoadedAddons[8].Pointer = 263582760;
                _scriptedAnswers.LoadedAddons[9].Pointer = 263581672;
                _scriptedAnswers.LoadedAddons[10].Pointer = 263583016;
                _scriptedAnswers.LoadedAddons[11].Pointer = 263584840;
                _scriptedAnswers.LoadedAddons[12].Pointer = 263652584;
                _scriptedAnswers.LoadedAddons[13].Pointer = 263578376;
                _scriptedAnswers.LoadedAddons[14].Pointer = 263654952;
                _scriptedAnswers.LoadedAddons[15].Pointer = 263651560;
                _scriptedAnswers.LoadedAddons[16].Pointer = 263655208;
                _scriptedAnswers.LoadedAddons[17].Pointer = 263657032;
                _scriptedAnswers.LoadedAddons[18].Pointer = 263658088;
                _scriptedAnswers.LoadedAddons[19].Pointer = 263575352;
                _scriptedAnswers.LoadedAddons[0].Data = new byte[] { 0x47, 0x61, 0x74, 0x68, 0x65, 0x72, 0x65, 0x72, 0x00, 0x00, 0x00, 0x00, 0x08, 0xBA, 0xB5, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x68, 0x65, 0x72, 0x65, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x54, 0x69, 0x74, 0x6C, 0x65, 0x00, 0x00, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[1].Data = new byte[] { 0x51, 0x75, 0x65, 0x73, 0x74, 0x48, 0x65, 0x6C, 0x70, 0x65, 0x72, 0x00, 0x74, 0x5C, 0x67, 0x74, 0x43, 0x6F, 0x6D, 0x62, 0x61, 0x74, 0x52, 0x61, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xCC, 0xD0, 0xB5, 0x0F, 0x88, 0xD1, 0xB5, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[2].Data = new byte[] { 0x72, 0x65, 0x63, 0x6F, 0x75, 0x6E, 0x74, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x54, 0x69, 0x74, 0x6C, 0x65, 0x00, 0x00, 0x00, 0x0D, 0x08, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x52, 0x65, 0x63, 0x6F, 0x75, 0x6E, 0x74, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[3].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x41, 0x72, 0x63, 0x61, 0x6E, 0x65, 0x42, 0x61, 0x72, 0x00, 0x2E, 0x6C, 0x75, 0x61, 0x0A, 0x47, 0x55, 0x49, 0x0D, 0x1C, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x58, 0x50, 0x65, 0x72, 0x6C, 0x43, 0x6F, 0x6E, 0x66, 0x69, 0x67, 0x53, 0x61, 0x76, 0x65, 0x50 };
                _scriptedAnswers.LoadedAddons[4].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x43, 0x75, 0x73, 0x74, 0x6F, 0x6D, 0x48, 0x69, 0x67, 0x68, 0x6C, 0x69, 0x67, 0x68, 0x74, 0x00, 0x65, 0x20, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xCC, 0xDE, 0xB5, 0x0F, 0xCD, 0xDE, 0xB5, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[5].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x4F, 0x70, 0x74, 0x69, 0x6F, 0x6E, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x12, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x52, 0x61, 0x69, 0x64, 0x4D, 0x6F, 0x6E, 0x69, 0x74, 0x6F };
                _scriptedAnswers.LoadedAddons[6].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x50, 0x61, 0x72, 0x74, 0x79, 0x00, 0x08, 0xE5, 0xB5, 0x0F, 0x00, 0x00, 0x00, 0x00, 0x72, 0x6C, 0x5F, 0x50, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x54, 0x69, 0x74, 0x6C, 0x65, 0x00, 0x00, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[7].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x50, 0x61, 0x72, 0x74, 0x79, 0x50, 0x65, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xCC, 0xEB, 0xB5, 0x0F, 0xCD, 0xEB, 0xB5, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[8].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x50, 0x6C, 0x61, 0x79, 0x65, 0x72, 0x42, 0x75, 0x66, 0x66, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x4C, 0xF4, 0xB5, 0x0F, 0x4D, 0xF4, 0xB5, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[9].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x50, 0x6C, 0x61, 0x79, 0x65, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x1C, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x3A, 0x17, 0x96, 0xC2, 0x64, 0xF4, 0xB5, 0x0F, 0x88, 0xF4, 0xB5, 0x0F, 0x94, 0xF4, 0xB5, 0x0F };
                _scriptedAnswers.LoadedAddons[10].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x50, 0x6C, 0x61, 0x79, 0x65, 0x72, 0x50, 0x65, 0x74, 0x00, 0x00, 0x28, 0xB2, 0x8D, 0xF3, 0x57, 0x9E, 0x03, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x4C, 0xF5, 0xB5, 0x0F, 0x4D, 0xF5, 0xB5, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[11].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x52, 0x61, 0x69, 0x64, 0x41, 0x64, 0x6D, 0x69, 0x6E, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x54, 0x69, 0x74, 0x6C, 0x65, 0x00, 0x00, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[12].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x52, 0x61, 0x69, 0x64, 0x48, 0x65, 0x6C, 0x70, 0x65, 0x72, 0x00, 0x63, 0x65, 0x52, 0x69, 0x64, 0x65, 0x72, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0C, 0x05, 0xB7, 0x0F, 0x0D, 0x05, 0xB7, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[13].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x52, 0x61, 0x69, 0x64, 0x4D, 0x6F, 0x6E, 0x69, 0x74, 0x6F, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x4E, 0x6F, 0x74, 0x65, 0x73, 0x00, 0x52, 0x61, 0x0D, 0x07, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[14].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x52, 0x61, 0x69, 0x64, 0x50, 0x65, 0x74, 0x73, 0x00, 0x5C, 0x54, 0x45, 0x58, 0x54, 0x55, 0x52, 0x45, 0x53, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x4C, 0x0E, 0xB7, 0x0F, 0x4D, 0x0E, 0xB7, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[15].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x52, 0x61, 0x69, 0x64, 0x46, 0x72, 0x61, 0x6D, 0x65, 0x73, 0x00, 0x55, 0x52, 0x45, 0x5C, 0x45, 0x74, 0x68, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x0C, 0x01, 0xB7, 0x0F, 0x0D, 0x01, 0xB7, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[16].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x54, 0x61, 0x72, 0x67, 0x65, 0x74, 0x00, 0x6B, 0x2B, 0x09, 0x00, 0x74, 0x82, 0x43, 0xFE, 0x57, 0x9E, 0x03, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x4C, 0x0F, 0xB7, 0x0F, 0x4D, 0x0F, 0xB7, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[17].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x54, 0x61, 0x72, 0x67, 0x65, 0x74, 0x54, 0x61, 0x72, 0x67, 0x65, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x54, 0x69, 0x74, 0x6C, 0x65, 0x00, 0x00, 0x00, 0x0D, 0x06, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[18].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x5F, 0x54, 0x75, 0x74, 0x6F, 0x72, 0x69, 0x61, 0x6C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0D, 0x30, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x8C, 0x1A, 0xB7, 0x0F, 0x8D, 0x1A, 0xB7, 0x0F, 0x04, 0x00, 0x00, 0x00 };
                _scriptedAnswers.LoadedAddons[19].Data = new byte[] { 0x58, 0x50, 0x65, 0x72, 0x6C, 0x00, 0x00, 0x00, 0x0D, 0x1C, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0xA0, 0xA7, 0x54, 0x5E, 0x4C, 0xD4, 0xB5, 0x0F, 0x4D, 0xD4, 0xB5, 0x0F, 0xD4, 0xD6, 0xB5, 0x0F, 0xB9, 0xD2, 0xB5, 0x0F, 0x88, 0xD7, 0xB5, 0x0F, 0x08, 0xD8, 0xB5, 0x0F, 0x00, 0x00, 0x00, 0x00 };
            }
        }

        bool AnswerAddonsScan(ByteBuffer results, uint memoryOffset, byte bytesToRead)
        {
            if (_scriptedAnswers.LoadedAddons == null)
                return false;

            for (uint i = 0; i < _scriptedAnswers.LoadedAddons.Length; i++)
            {
                if (memoryOffset == (_scriptedAnswers.LoadedAddonNamesArrayPtr + i * 4))
                {
                    results.WriteBool(false);
                    results.WriteUInt32(_scriptedAnswers.LoadedAddons[i].Pointer);
                    return true;
                }

                if (memoryOffset == _scriptedAnswers.LoadedAddons[i].Pointer &&
                    bytesToRead <= _scriptedAnswers.LoadedAddons[i].Data.Length)
                {
                    results.WriteBool(false);
                    results.WriteBytes(_scriptedAnswers.LoadedAddons[i].Data, bytesToRead);
                    return true;
                }
            }

            return false;
        }

        struct ReadMemoryAnswer
        {
            public uint Address;
            public uint Length;
            public byte[] Result;
        }

        List<ReadMemoryAnswer> _readMemoryAnswers = new List<ReadMemoryAnswer>();

        void InitializeWardenWinReadMemoryAnswers()
        {
            if (LegacyVersion.Build == ClientVersionBuild.V1_12_1_5875)
            {
                ReadMemoryAnswer answer;

                // Scans from new VMaNGOS

                answer.Address = 8679268;
                answer.Length = 6;
                answer.Result = new byte[] { 0x68, 0x65, 0x61, 0x64, 0x65, 0x72 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8530960;
                answer.Length = 6;
                answer.Result = new byte[] { 0x53, 0x59, 0x53, 0x54, 0x45, 0x4d };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151666;
                answer.Length = 4;
                answer.Result = new byte[] { 0xd8, 0x93, 0xfe, 0xc0 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151646;
                answer.Length = 2;
                answer.Result = new byte[] { 0x30, 0x75 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6382555;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8A, 0x47, 0x4D };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6380789;
                answer.Length = 1;
                answer.Result = new byte[] { 0xf8 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151647;
                answer.Length = 1;
                answer.Result = new byte[] { 0x75 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8152026;
                answer.Length = 4;
                answer.Result = new byte[] { 0x8b, 0x4f, 0x78, 0x89 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6504892;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x25 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6383433;
                answer.Length = 2;
                answer.Result = new byte[] { 0x78, 0x0f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6284623;
                answer.Length = 1;
                answer.Result = new byte[] { 0xf4 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6504931;
                answer.Length = 2;
                answer.Result = new byte[] { 0x85, 0xd2 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151565;
                answer.Length = 2;
                answer.Result = new byte[] { 0x20, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 7153475;
                answer.Length = 6;
                answer.Result = new byte[] { 0x89, 0x0d, 0x50, 0x9c, 0xce, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 7138894;
                answer.Length = 6;
                answer.Result = new byte[] { 0xa3, 0xd8, 0x9b, 0xce, 0x00, 0xeb };
                _readMemoryAnswers.Add(answer);

                answer.Address = 7138907;
                answer.Length = 6;
                answer.Result = new byte[] { 0x89, 0x0d, 0xd8, 0x9b, 0xce, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6993044;
                answer.Length = 1;
                answer.Result = new byte[] { 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6502300;
                answer.Length = 1;
                answer.Result = new byte[] { 0xfc };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6340512;
                answer.Length = 2;
                answer.Result = new byte[] { 0x7f, 0x7d };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6380455;
                answer.Length = 4;
                answer.Result = new byte[] { 0xf4, 0x01, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151657;
                answer.Length = 4;
                answer.Result = new byte[] { 0x48, 0x8c, 0x11, 0xc1 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6992319;
                answer.Length = 3;
                answer.Result = new byte[] { 0x89, 0x47, 0x04 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6340529;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x6c };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6356016;
                answer.Length = 10;
                answer.Result = new byte[] { 0xc7, 0x05, 0x88, 0xd8, 0xc4, 0x00, 0x0c, 0x00, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4730584;
                answer.Length = 6;
                answer.Result = new byte[] { 0x0f, 0x8c, 0xe1, 0x00, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4803152;
                answer.Length = 7;
                answer.Result = new byte[] { 0xa1, 0xc0, 0xea, 0xce, 0x00, 0x85, 0xc0 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5946704;
                answer.Length = 6;
                answer.Result = new byte[] { 0x8b, 0xd1, 0x8b, 0x0d, 0x80, 0xe0 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6340543;
                answer.Length = 2;
                answer.Result = new byte[] { 0x75, 0x46 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5341282;
                answer.Length = 1;
                answer.Result = new byte[] { 0x7f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4989376;
                answer.Length = 1;
                answer.Result = new byte[] { 0x72 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8145237;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8B, 0x49, 0x08 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6392083;
                answer.Length = 8;
                answer.Result = new byte[] { 0x8b, 0x45, 0x08, 0x50, 0xe8, 0x24, 0xda, 0x1a };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8146241;
                answer.Length = 10;
                answer.Result = new byte[] { 0xd9, 0x81, 0x8c, 0x00, 0x00, 0x00, 0x8b, 0xe5, 0x5d, 0xc2 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6995731;
                answer.Length = 1;
                answer.Result = new byte[] { 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6964859;
                answer.Length = 1;
                answer.Result = new byte[] { 0x75 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6382558;
                answer.Length = 10;
                answer.Result = new byte[] { 0x84, 0xc0, 0x74, 0x17, 0x8b, 0x86, 0xa4, 0x00, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151997;
                answer.Length = 3;
                answer.Result = new byte[] { 0x89, 0x51, 0x08 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8152025;
                answer.Length = 1;
                answer.Result = new byte[] { 0x34 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6516436;
                answer.Length = 1;
                answer.Result = new byte[] { 0xfc };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6501616;
                answer.Length = 1;
                answer.Result = new byte[] { 0xfc };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6511674;
                answer.Length = 1;
                answer.Result = new byte[] { 0xfc };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6513048;
                answer.Length = 1;
                answer.Result = new byte[] { 0xfc };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6514072;
                answer.Length = 1;
                answer.Result = new byte[] { 0xfc };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8152029;
                answer.Length = 3;
                answer.Result = new byte[] { 0x89, 0x4e, 0x38 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4847346;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8b, 0x45, 0xd4 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4847069;
                answer.Length = 4;
                answer.Result = new byte[] { 0x74, 0x18, 0x68, 0xEF };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8155231;
                answer.Length = 3;
                answer.Result = new byte[] { 0x00, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6356849;
                answer.Length = 4;
                answer.Result = new byte[] { 0x74, 0x68, 0x8B, 0x87 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6354889;
                answer.Length = 6;
                answer.Result = new byte[] { 0x0f, 0x8a, 0x71, 0xff, 0xff, 0xff };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4657642;
                answer.Length = 1;
                answer.Result = new byte[] { 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6211360;
                answer.Length = 8;
                answer.Result = new byte[] { 0x55, 0x8b, 0xec, 0x83, 0xec, 0x0c, 0x8b, 0x45 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8153504;
                answer.Length = 3;
                answer.Result = new byte[] { 0x55, 0x8b, 0xec };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6214285;
                answer.Length = 6;
                answer.Result = new byte[] { 0x8b, 0x82, 0x50, 0x0e, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151558;
                answer.Length = 11;
                answer.Result = new byte[] { 0x25, 0xff, 0xff, 0xdf, 0xfb, 0x0d, 0x00, 0x20, 0x00, 0x00, 0x89 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8155228;
                answer.Length = 6;
                answer.Result = new byte[] { 0x89, 0x86, 0x8c, 0x00, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6356837;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6751806;
                answer.Length = 1;
                answer.Result = new byte[] { 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4657632;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x0a };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151976;
                answer.Length = 4;
                answer.Result = new byte[] { 0x84, 0xe5, 0xff, 0xff };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6214371;
                answer.Length = 6;
                answer.Result = new byte[] { 0x8b, 0xb1, 0x54, 0x0e, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6818689;
                answer.Length = 5;
                answer.Result = new byte[] { 0xa3, 0x88, 0xf2, 0xc7, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6186028;
                answer.Length = 5;
                answer.Result = new byte[] { 0xc7, 0x05, 0xac, 0xd2, 0xc4 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5473808;
                answer.Length = 4;
                answer.Result = new byte[] { 0x30, 0x85, 0x53, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4208171;
                answer.Length = 3;
                answer.Result = new byte[] { 0x6b, 0x2c, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 7119285;
                answer.Length = 1;
                answer.Result = new byte[] { 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4729827;
                answer.Length = 1;
                answer.Result = new byte[] { 0x5e };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6354512;
                answer.Length = 6;
                answer.Result = new byte[] { 0x0f, 0x84, 0xea, 0x00, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5053463;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x15 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8139737;
                answer.Length = 5;
                answer.Result = new byte[] { 0xd8, 0x4e, 0x14, 0xde, 0xc1 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8902804;
                answer.Length = 4;
                answer.Result = new byte[] { 0x8e, 0x97, 0x70, 0x42 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8902808;
                answer.Length = 4;
                answer.Result = new byte[] { 0x00, 0x00, 0xe0, 0x40 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8154755;
                answer.Length = 7;
                answer.Result = new byte[] { 0x81, 0x66, 0x40, 0x3f, 0xff, 0xdf, 0xff };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8445948;
                answer.Length = 4;
                answer.Result = new byte[] { 0xbb, 0x8d, 0x24, 0x3f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6493717;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x1d };
                _readMemoryAnswers.Add(answer);

                answer.Address = 12900744;
                answer.Length = 4;
                answer.Result = new byte[] { 0x00, 0x00, 0xc8, 0x43 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8784512;
                answer.Length = 4;
                answer.Result = new byte[] { 0x00, 0x00, 0x61, 0x44 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8423860;
                answer.Length = 4;
                answer.Result = new byte[] { 0xdb, 0x0f, 0xc9, 0x3f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5470880;
                answer.Length = 8;
                answer.Result = new byte[] { 0x55, 0x8b, 0xec, 0x8b, 0x15, 0x6c, 0xd4, 0xc0 };
                _readMemoryAnswers.Add(answer);

                // Scans from old VMaNGOS

                answer.Address = 6392089;
                answer.Length = 4;
                answer.Result = new byte[] { 0xda, 0x1a, 0x00, 0x5d };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8679320;
                answer.Length = 6;
                answer.Result = new byte[] { 0x77, 0x69, 0x6e, 0x64, 0x6f, 0x77 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8679196;
                answer.Length = 6;
                answer.Result = new byte[] { 0x68, 0x69, 0x64, 0x64, 0x65, 0x6e };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4730579;
                answer.Length = 2;
                answer.Result = new byte[] { 0x85, 0xc9 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4803159;
                answer.Length = 2;
                answer.Result = new byte[] { 0x56, 0x8b };
                _readMemoryAnswers.Add(answer);

                // Scans from Everlook

                answer.Address = 7119406;
                answer.Length = 8;
                answer.Result = new byte[] { 0xa3, 0x78, 0x89, 0xce, 0x00, 0xc7, 0x05, 0x74 };
                _readMemoryAnswers.Add(answer);

                // Scans from Kronos

                answer.Address = 6392088;
                answer.Length = 8;
                answer.Result = new byte[] { 0x24, 0xda, 0x1a, 0x00, 0x5d, 0xc2, 0x08, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6392087;
                answer.Length = 6;
                answer.Result = new byte[] { 0xE8, 0x24, 0xDA, 0x1A, 0x00, 0x5D };
                _readMemoryAnswers.Add(answer);
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V1_12_2_6005)
            {
                ReadMemoryAnswer answer;

                // Scans from new VMaNGOS

                answer.Address = 8679268;
                answer.Length = 6;
                answer.Result = new byte[] { 0x68, 0x65, 0x61, 0x64, 0x65, 0x72 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8530960;
                answer.Length = 6;
                answer.Result = new byte[] { 0x53, 0x59, 0x53, 0x54, 0x45, 0x4d };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5470880;
                answer.Length = 8;
                answer.Result = new byte[] { 0x55, 0x8b, 0xec, 0x8b, 0x15, 0x6c, 0xd4, 0xc0 };
                _readMemoryAnswers.Add(answer);

                // Scans from old VMaNGOS

                answer.Address = 8151622;
                answer.Length = 11;
                answer.Result = new byte[] { 0x25, 0xff, 0xff, 0xdf, 0xfb, 0x0d, 0x00, 0x20, 0x00, 0x00, 0x89 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151730;
                answer.Length = 4;
                answer.Result = new byte[] { 0xd8, 0x93, 0xfe, 0xc0 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151721;
                answer.Length = 4;
                answer.Result = new byte[] { 0x48, 0x8c, 0x11, 0xc1 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8151710;
                answer.Length = 2;
                answer.Result = new byte[] { 0x30, 0x75 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8145301;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8b, 0x49, 0x08 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8152090;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8b, 0x4f, 0x78 };
                _readMemoryAnswers.Add(answer);
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V1_12_3_6141)
            {
                ReadMemoryAnswer answer;

                answer.Address = 8696620;
                answer.Length = 6;
                answer.Result = new byte[] { 0x68, 0x65, 0x61, 0x64, 0x65, 0x72 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8547832;
                answer.Length = 6;
                answer.Result = new byte[] { 0x53, 0x59, 0x53, 0x54, 0x45, 0x4d };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5474448;
                answer.Length = 8;
                answer.Result = new byte[] { 0x55, 0x8b, 0xec, 0x8b, 0x15, 0x14, 0x1b, 0xc1 };
                _readMemoryAnswers.Add(answer);
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V2_4_3_8606)
            {
                ReadMemoryAnswer answer;

                // Scans from CMaNGOS

                answer.Address = 9093388;
                answer.Length = 6;
                answer.Result = new byte[] { 0x68, 0x65, 0x61, 0x64, 0x65, 0x72 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 9036012;
                answer.Length = 6;
                answer.Result = new byte[] { 0x53, 0x59, 0x53, 0x54, 0x45, 0x4d };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8100097;
                answer.Length = 4;
                answer.Result = new byte[] { 0xc8, 0x7a, 0x8f, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 9403080;
                answer.Length = 4;
                answer.Result = new byte[] { 0xd8, 0x93, 0xfe, 0xc0 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8100083;
                answer.Length = 4;
                answer.Result = new byte[] { 0x20, 0x00, 0x74, 0x08 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6105764;
                answer.Length = 5;
                answer.Result = new byte[] { 0x38, 0x5f, 0x4d, 0x74, 0x12 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6103822;
                answer.Length = 1;
                answer.Result = new byte[] { 0xf8 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8100062;
                answer.Length = 2;
                answer.Result = new byte[] { 0x75, 0x41 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8103104;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8b, 0x4f, 0x7c };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6525996;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x19 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6106878;
                answer.Length = 2;
                answer.Result = new byte[] { 0x78, 0x19 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6403348;
                answer.Length = 1;
                answer.Result = new byte[] { 0xf8 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6525986;
                answer.Length = 7;
                answer.Result = new byte[] { 0xf7, 0x45, 0xf8, 0x00, 0x10, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8099964;
                answer.Length = 3;
                answer.Result = new byte[] { 0x10, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 9208728;
                answer.Length = 4;
                answer.Result = new byte[] { 0xbb, 0x8d, 0x24, 0x3f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8095957;
                answer.Length = 3;
                answer.Result = new byte[] { 0x89, 0x48, 0x08 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8979976;
                answer.Length = 8;
                answer.Result = new byte[] { 0x00, 0x00, 0x00, 0xe0, 0x4d, 0x62, 0x50, 0x3f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6638471;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x1E };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4685455;
                answer.Length = 1;
                answer.Result = new byte[] { 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4685480;
                answer.Length = 1;
                answer.Result = new byte[] { 0x74 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4685502;
                answer.Length = 5;
                answer.Result = new byte[] { 0xe8, 0x9d, 0xfd, 0x1d, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4685631;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8b, 0x45, 0x0c };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4685653;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8b, 0x55, 0x08 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8100021;
                answer.Length = 1;
                answer.Result = new byte[] { 0x6b };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8100052;
                answer.Length = 1;
                answer.Result = new byte[] { 0x4c };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8100063;
                answer.Length = 1;
                answer.Result = new byte[] { 0x41 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8100078;
                answer.Length = 1;
                answer.Result = new byte[] { 0x32 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4760304;
                answer.Length = 2;
                answer.Result = new byte[] { 0x72, 0x1b };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4840352;
                answer.Length = 6;
                answer.Result = new byte[] { 0x55, 0x8b, 0xec, 0x83, 0x3d, 0x40 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6518444;
                answer.Length = 2;
                answer.Result = new byte[] { 0xde, 0xca };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6965758;
                answer.Length = 4;
                answer.Result = new byte[] { 0x0f, 0x84, 0xb3, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4774481;
                answer.Length = 3;
                answer.Result = new byte[] { 0x0f, 0x84, 0x65 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4653019;
                answer.Length = 3;
                answer.Result = new byte[] { 0x83, 0xf8, 0x03 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4785563;
                answer.Length = 2;
                answer.Result = new byte[] { 0x75, 0x20 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4840370;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x65 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4896176;
                answer.Length = 5;
                answer.Result = new byte[] { 0xa1, 0xcc, 0xec, 0xc6, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4912512;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x60 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 4912599;
                answer.Length = 2;
                answer.Result = new byte[] { 0x75, 0x09 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5433092;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x3c };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5524941;
                answer.Length = 2;
                answer.Result = new byte[] { 0x7f, 0x17 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 5634208;
                answer.Length = 8;
                answer.Result = new byte[] { 0x55, 0x8b, 0xec, 0x56, 0x8b, 0xf1, 0x83, 0x7e };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6160566;
                answer.Length = 6;
                answer.Result = new byte[] { 0x8b, 0x80, 0xe0, 0x10, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6181252;
                answer.Length = 6;
                answer.Result = new byte[] { 0x8b, 0xb1, 0xe4, 0x10, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6321600;
                answer.Length = 6;
                answer.Result = new byte[] { 0x8b, 0x81, 0xd4, 0x0e, 0x00, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6377767;
                answer.Length = 3;
                answer.Result = new byte[] { 0x0f, 0x85, 0x60 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6559495;
                answer.Length = 2;
                answer.Result = new byte[] { 0x89, 0x31 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6563465;
                answer.Length = 2;
                answer.Result = new byte[] { 0xf3, 0xa5 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6583320;
                answer.Length = 2;
                answer.Result = new byte[] { 0x74, 0x13 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6966126;
                answer.Length = 4;
                answer.Result = new byte[] { 0x74, 0x1d, 0x8b, 0x96 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 6998506;
                answer.Length = 4;
                answer.Result = new byte[] { 0x75, 0x06, 0x32, 0xc0 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 7146485;
                answer.Length = 2;
                answer.Result = new byte[] { 0xff, 0xd2 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 7641168;
                answer.Length = 6;
                answer.Result = new byte[] { 0x8b, 0x0d, 0x14, 0xf8, 0xe1, 0x00 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8095301;
                answer.Length = 2;
                answer.Result = new byte[] { 0x75, 0x13 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8095954;
                answer.Length = 3;
                answer.Result = new byte[] { 0x8b, 0x49, 0x08 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8103107;
                answer.Length = 3;
                answer.Result = new byte[] { 0x89, 0x4e, 0x3c };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8979979;
                answer.Length = 5;
                answer.Result = new byte[] { 0xe0, 0x4d, 0x62, 0x50, 0x3f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 9208732;
                answer.Length = 4;
                answer.Result = new byte[] { 0x36, 0x30, 0x61, 0x3f };
                _readMemoryAnswers.Add(answer);

                answer.Address = 9208920;
                answer.Length = 8;
                answer.Result = new byte[] { 0x00, 0x00, 0x00, 0xc0, 0x85, 0x4a, 0x33, 0x40 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 9208923;
                answer.Length = 5;
                answer.Result = new byte[] { 0xc0, 0x85, 0x4a, 0x33, 0x40 };
                _readMemoryAnswers.Add(answer);

                answer.Address = 12339960;
                answer.Length = 4;
                answer.Result = new byte[] { 0x8e, 0x97, 0x70, 0x42 };
                _readMemoryAnswers.Add(answer);

                // Scans from Hellground

                answer.Address = 8016079;
                answer.Length = 6;
                answer.Result = new byte[] { 0x5E, 0x8B, 0xE5, 0x5D, 0xC3, 0x8B };
                _readMemoryAnswers.Add(answer);

                answer.Address = 8054762;
                answer.Length = 2;
                answer.Result = new byte[] { 0xFF, 0xFF };
                _readMemoryAnswers.Add(answer);

                // Scans from Netherwing

                answer.Address = 12209040;
                answer.Length = 4;
                answer.Result = new byte[] { 0x00, 0x00, 0xC8, 0x43 };
                _readMemoryAnswers.Add(answer);
            }
        }

        const uint WOW_IMAGE_BASE = 0x400000;

        byte[] GetReadMemoryAnswer(uint memoryOffset, byte bytesToRead)
        {
            // check predefined answers
            foreach (var itr in _readMemoryAnswers)
            {
                if (itr.Address == memoryOffset && itr.Length >= bytesToRead)
                {
                    return itr.Result;
                }
            }

            // try to find answer in the exe file
            if (_legacyClient != null)
            {
                System.Diagnostics.Trace.Assert(memoryOffset > WOW_IMAGE_BASE);
                memoryOffset -= WOW_IMAGE_BASE;
                using (BinaryReader reader = new BinaryReader(_legacyClient, System.Text.Encoding.Default, true))
                {
                    if (reader.BaseStream.Length < (memoryOffset + bytesToRead))
                        return null;

                    reader.BaseStream.Position = memoryOffset;
                    byte[] memory = reader.ReadBytes(bytesToRead);

                    Log.Print(LogType.Warn, $"Using READ_MEMORY answer for address {memoryOffset} found in exe.");
                    return memory;
                }
            }

            return null;
        }

        struct FindCodeAnswer
        {
            public uint Address;
            public byte[] Data;
            public bool Found;
        }

        List<FindCodeAnswer> _findCodeAnswers = new List<FindCodeAnswer>();

        void InitializeWardenWinFindCodeAnswers()
        {
            FindCodeAnswer answer;

            if (LegacyVersion.Build == ClientVersionBuild.V1_12_1_5875)
            {
                answer.Address = 0;
                answer.Data = new byte[] { 0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 149;
                answer.Data = new byte[] { 0x3c, 0x9b, 0x58, 0x6b, 0x30 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 156;
                answer.Data = new byte[] { 0x6f, 0x3c, 0x9b, 0x58, 0x91, 0x1c, 0x9f, 0x58 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 198;
                answer.Data = new byte[] { 0x9b, 0x58, 0xa4, 0x1f, 0xbc, 0x58, 0x45, 0x3c, 0x9b, 0x58, 0xb4, 0x1f };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 250;
                answer.Data = new byte[] { 0x9d, 0x58, 0x6f, 0x3c, 0x9b, 0x58, 0x52, 0x69, 0x63, 0x68, 0x6e };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 9977;
                answer.Data = new byte[] { 0x8b, 0x45, 0xfc, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x52, 0x56, 0x50, 0xe8, 0x56, 0x5d, 0x24, 0x00, 0x85, 0xc0, 0x75, 0x13, 0xe8, 0xdd, 0x40, 0x05, 0x00, 0x50, 0x68, 0x40, 0xe4, 0x82, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 12905;
                answer.Data = new byte[] { 0x45, 0xb4, 0x50, 0xe8, 0x4f, 0x72, 0x24, 0x00, 0x85, 0xc0, 0x75, 0x0f, 0x33, 0xc9, 0x85, 0xff, 0x0f, 0x95, 0xc1, 0x49, 0x8b, 0xf1, 0xe9, 0x7d, 0x01, 0x00, 0x00, 0x68, 0xff, 0xff, 0xff, 0x7f, 0x68, 0xbc, 0xec, 0x82 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 12985;
                answer.Data = new byte[] { 0xb4, 0xec, 0x82, 0x00, 0x8d, 0x45, 0xb4, 0x50, 0xe8, 0xfa, 0x71, 0x24, 0x00, 0x85, 0xc0, 0x0f, 0x85, 0x65, 0x01, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xe9, 0x29, 0x01, 0x00, 0x00, 0x68, 0xff, 0xff, 0xff, 0x7f };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 13033;
                answer.Data = new byte[] { 0x24, 0x00, 0x85, 0xc0, 0x0f, 0x85, 0x40, 0x01, 0x00, 0x00, 0x85, 0xff, 0x74, 0x08, 0x83, 0xe6, 0xfe, 0xe9, 0x02, 0x01, 0x00, 0x00, 0x83, 0xce, 0x01, 0xe9, 0xfa, 0x00, 0x00, 0x00, 0x68, 0xff, 0xff, 0xff, 0x7f, 0x68 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 13250;
                answer.Data = new byte[] { 0x00, 0x8d, 0x45, 0xb4, 0x50, 0xe8, 0xf4, 0x70, 0x24, 0x00, 0x85, 0xc0, 0x75, 0x63, 0x85 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 13538;
                answer.Data = new byte[] { 0x88, 0x00, 0x85, 0xc0, 0x74, 0x10, 0x8b, 0x48, 0x28, 0x85, 0xc9, 0x75, 0x09, 0x8b, 0x4d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 13634;
                answer.Data = new byte[] { 0x1c, 0x24, 0xe8, 0xb7, 0x66, 0x18, 0x00, 0xb0, 0x01, 0x8b, 0xe5 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 13856;
                answer.Data = new byte[] { 0x33, 0xd2, 0x33, 0xc9, 0xe8, 0x87, 0x07, 0x1b, 0x00, 0xe8 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 16507;
                answer.Data = new byte[] { 0x00, 0x8b, 0xe5, 0x5d, 0xc3, 0xb0, 0x01, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 17282;
                answer.Data = new byte[] { 0x64, 0xf8, 0x7f, 0x00, 0xd8, 0x0d, 0x64, 0xf8, 0x7f, 0x00, 0xd9, 0x1d, 0xa4, 0x26, 0x88 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 17522;
                answer.Data = new byte[] { 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe9 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 17666;
                answer.Data = new byte[] { 0xa4, 0xf8, 0x7f, 0x00, 0xd8, 0x0d, 0xa4, 0xf8, 0x7f, 0x00, 0xd9 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 17762;
                answer.Data = new byte[] { 0xa3, 0xc2, 0x00, 0x40, 0x83, 0xf8, 0x01, 0xa3, 0xc4, 0xa3, 0xc2 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 17890;
                answer.Data = new byte[] { 0x73, 0x13, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x0c, 0xc7, 0x47 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 17906;
                answer.Data = new byte[] { 0xb9, 0x40, 0x00, 0x00, 0x00, 0x33, 0xd2, 0x8b, 0xc6, 0xf7, 0xf1 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 17938;
                answer.Data = new byte[] { 0x00, 0x8d, 0x1c, 0xb5, 0x00, 0x00, 0x00, 0x00, 0x53, 0x50, 0x89 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 18680;
                answer.Data = new byte[] { 0x8b, 0xf1, 0xe8, 0xb1, 0x61, 0x01, 0x00, 0x83, 0xf8, 0xff, 0x74, 0x17, 0x83, 0xf8, 0x20, 0x75, 0x12, 0x03, 0x75, 0xfc, 0x8d, 0x55, 0xfc, 0x8b, 0xce, 0xe8, 0x9a, 0x61, 0x01, 0x00, 0x83, 0xf8, 0xff, 0x75, 0xe9 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 18700;
                answer.Data = new byte[] { 0x8d, 0x55, 0xfc, 0x8b, 0xce, 0xe8, 0x9a, 0x61, 0x01, 0x00, 0x83, 0xf8, 0xff, 0x75, 0xe9, 0x8b, 0xc6, 0x5e, 0x8b, 0xe5, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 20512;
                answer.Data = new byte[] { 0x00, 0x00, 0x89, 0x45, 0xf0, 0x66, 0x89, 0x4d, 0xf4, 0x88, 0x55, 0xf6, 0xe8, 0x1f, 0x35, 0x06 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 21660;
                answer.Data = new byte[] { 0x90, 0x90, 0x90, 0x90, 0xd9, 0x05, 0x40, 0xfa, 0x7f, 0x00, 0xd8, 0x0d, 0x40, 0xfa, 0x7f };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 21826;
                answer.Data = new byte[] { 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 22792;
                answer.Data = new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xd9, 0x05, 0xd0, 0xfa, 0x7f, 0x00, 0xd8, 0x0d, 0xd0, 0xfa, 0x7f, 0x00, 0xd9, 0x1d, 0x1c, 0x28, 0x88 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 24812;
                answer.Data = new byte[] { 0x90, 0x90, 0x90, 0x90, 0xe9, 0x0b, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 25724;
                answer.Data = new byte[] { 0x40, 0xf1, 0x82, 0x00, 0x50, 0xe8, 0xaa, 0xff, 0x23, 0x00, 0x39, 0x3d, 0x54, 0x2b, 0x88, 0x00, 0x89, 0x3d, 0x60, 0x2b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 27270;
                answer.Data = new byte[] { 0x00, 0x80, 0x3f, 0x6a, 0x00, 0x68, 0x00, 0x00, 0x80, 0x3f, 0x6a, 0x00, 0x68 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 28704;
                answer.Data = new byte[] { 0xdf, 0xe0, 0xf6, 0xc4, 0x41, 0x74, 0x0b, 0x83, 0xc2, 0x60, 0x46, 0x3b, 0xf1, 0x89, 0x75, 0xfc };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 28920;
                answer.Data = new byte[] { 0x07, 0x00, 0x00, 0x00, 0xe8, 0x5f, 0x2d, 0x18, 0x00, 0x8b, 0x15, 0xe8, 0x28, 0x88, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x18, 0x8d, 0x42 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 28928;
                answer.Data = new byte[] { 0x00, 0x8b, 0x15, 0xe8, 0x28, 0x88, 0x00, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x18, 0x8d, 0x42, 0x0c, 0x50 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 28940;
                answer.Data = new byte[] { 0x18, 0x8d, 0x42, 0x0c, 0x50, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x18, 0x8d, 0x4a, 0x14, 0x51, 0x8b, 0x4d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 28956;
                answer.Data = new byte[] { 0x4d, 0xfc, 0x6a, 0x00, 0x6a, 0x00, 0x6a, 0x18, 0xe8, 0x77, 0x31, 0x18, 0x00, 0x57, 0x8b, 0xd3, 0xb9 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 29852;
                answer.Data = new byte[] { 0x28, 0x88, 0x00, 0x89, 0x1d, 0xe8, 0x28, 0x88, 0x00, 0x5b, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 29884;
                answer.Data = new byte[] { 0x89, 0x45, 0xf4, 0xa1, 0x70, 0x2b, 0x88, 0x00, 0x8d, 0x4d, 0xf4, 0x83, 0xc9, 0x01, 0x85, 0xc0, 0x56, 0x57, 0xc7, 0x45 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 29916;
                answer.Data = new byte[] { 0x00, 0x00, 0x00, 0xc7, 0x45, 0xec, 0x10, 0xfa, 0x7f, 0x00, 0x75, 0x45, 0x6a, 0x00, 0x6a, 0x01 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 30012;
                answer.Data = new byte[] { 0xfe, 0xff, 0xff, 0x68, 0x04, 0x01, 0x00, 0x00, 0x50, 0xe8, 0xa6, 0x32, 0x24, 0x00, 0x83, 0xc4 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 30044;
                answer.Data = new byte[] { 0x01, 0x8d, 0x4d, 0xe8, 0xe8, 0x1b, 0x34, 0x18, 0x00, 0x8b, 0x08, 0x6a, 0x00, 0x6a, 0x00, 0x51 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 31924;
                answer.Data = new byte[] { 0x00, 0x00, 0x53, 0x57, 0x89, 0x45, 0xf8, 0x90, 0x8d, 0x64, 0x24, 0x00, 0xd9, 0x05, 0x74, 0xfd, 0x7f, 0x00, 0xd8, 0x5d, 0xfc, 0xdf, 0xe0 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 34176;
                answer.Data = new byte[] { 0xd9, 0x05, 0xb8, 0xfc, 0x7f, 0x00, 0xd8, 0x0d, 0xb8, 0xfc, 0x7f, 0x00, 0xd9, 0x1d, 0xa0, 0x2d, 0x88, 0x00, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 36544;
                answer.Data = new byte[] { 0x55, 0x8b, 0xec, 0x8b, 0x45, 0x08, 0x53, 0x33, 0xdb, 0x56, 0x8b, 0xf1, 0x89, 0x1e, 0x89, 0x5e, 0x04, 0x89, 0x5e, 0x08, 0x8b, 0x48, 0x08, 0x57, 0x8b, 0x78, 0x04, 0x3b, 0xfb, 0x89, 0x4d, 0x08, 0x89, 0x3e, 0x74, 0x19, 0x53, 0x6a, 0xfe, 0x68, 0x5c, 0xf2, 0x82, 0x00, 0x8d, 0x14, 0xbd, 0x00, 0x00, 0x00, 0x00, 0x52, 0x53, 0xe8, 0x26 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 36907;
                answer.Data = new byte[] { 0xc3, 0x90, 0x90, 0x90, 0x90, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x55, 0x8b, 0xec };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 36924;
                answer.Data = new byte[] { 0x90, 0x90, 0x90, 0x90, 0x55, 0x8b, 0xec, 0x83, 0xec, 0x10, 0xa0, 0xf4, 0x38, 0x88, 0x00, 0x84, 0xc0, 0x0f, 0x85, 0xa1, 0x00, 0x00, 0x00, 0x32 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 37136;
                answer.Data = new byte[] { 0x00, 0x00, 0xe8, 0x59, 0x3c, 0x04, 0x00, 0x8b, 0x0d, 0xfc, 0x38, 0x88, 0x00, 0x85, 0xc9, 0x74, 0x0f, 0xe8, 0x4a, 0x8e, 0x1b, 0x00, 0xc7, 0x05, 0xfc, 0x38, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x56, 0x57, 0xbe, 0x2c, 0x2f, 0x88, 0x00, 0xbf };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 37180;
                answer.Data = new byte[] { 0x8d, 0x64, 0x24, 0x00, 0x83, 0x3e, 0x00, 0x74, 0x07, 0x8b, 0xce, 0xe8, 0xb4, 0x8b, 0x1b, 0x00, 0x81, 0xc6, 0x0c, 0x01, 0x00, 0x00, 0x4f, 0x75 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 38300;
                answer.Data = new byte[] { 0xd9, 0x1d, 0xe4, 0x38, 0x88, 0x00, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe9 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 41023;
                answer.Data = new byte[] { 0x89, 0x7d, 0xe4, 0x89, 0x45, 0xe8, 0x75, 0x4e, 0x48, 0xeb, 0x43, 0xdd, 0x45, 0x08, 0xdc, 0x1d, 0x78, 0xfe, 0x7f, 0x00, 0xdf, 0xe0, 0x9e, 0x76 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 41080;
                answer.Data = new byte[] { 0xe0, 0x9e, 0x73, 0x16, 0x8b, 0x45, 0x0c, 0x8d, 0x7a, 0x01, 0x85, 0xff, 0x89, 0x7d, 0xe4, 0x89, 0x45, 0xe8, 0x75, 0x09, 0x40, 0x89, 0x45, 0xe8 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 41096;
                answer.Data = new byte[] { 0x45, 0xe8, 0x75, 0x09, 0x40, 0x89, 0x45, 0xe8, 0xeb, 0x03, 0x8b, 0x7d, 0xe4, 0x66, 0x85, 0x4d, 0xea, 0x75, 0x61, 0xf7, 0x45, 0xe8, 0xff, 0xff };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 41127;
                answer.Data = new byte[] { 0x54, 0xdd, 0x45, 0xe4, 0x8d, 0x45, 0xf8, 0x50, 0x51, 0x51, 0xdd, 0x1c, 0x24, 0xe8, 0x2d, 0x26, 0x00, 0x00, 0x8b, 0x45, 0xf8, 0x83, 0xc4, 0x0c };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 41188;
                answer.Data = new byte[] { 0x1c, 0x24, 0xdd, 0x45, 0x10, 0x51, 0x51, 0xdd, 0x1c, 0x24, 0xdd, 0x45, 0x08, 0x51, 0x51, 0xdd, 0x1c, 0x24, 0x6a, 0x26, 0x6a, 0x12, 0xeb, 0x6c };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 41228;
                answer.Data = new byte[] { 0x00, 0x00, 0xf0, 0xff, 0x75, 0x60, 0x85, 0xff, 0x75, 0x5c, 0xdd, 0x45, 0xe4, 0x8d, 0x45, 0xf8, 0x50, 0x51, 0x51, 0xdd, 0x1c, 0x24, 0xe8, 0xbf };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 41280;
                answer.Data = new byte[] { 0x24, 0x00, 0x00, 0xdd, 0x5d, 0xe4, 0xdd, 0x45, 0xe4, 0x83, 0xc4, 0x0c, 0xff, 0x75, 0xfc, 0x51 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 45223;
                answer.Data = new byte[] { 0x8b, 0x44, 0x24, 0x20, 0x8b, 0x58, 0x08, 0x8b, 0x70, 0x0c, 0x83, 0xfe, 0xff, 0x74, 0x2e, 0x3b, 0x74, 0x24, 0x24, 0x74, 0x28, 0x8d, 0x34, 0x76 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 45324;
                answer.Data = new byte[] { 0x08, 0x75, 0x05, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0x53, 0x51, 0xbb, 0x54, 0xf3, 0x82, 0x00, 0xeb, 0x0a, 0x53, 0x51, 0xbb, 0x54, 0xf3, 0x82 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 49347;
                answer.Data = new byte[] { 0x82, 0x00, 0x39, 0x7e, 0x50, 0x75, 0x27, 0xff, 0x35, 0x20, 0xf3, 0x82, 0x00, 0xe8, 0xbc, 0xfb, 0xff, 0xff, 0x85, 0xc0, 0x59, 0x89, 0x46, 0x50 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 49564;
                answer.Data = new byte[] { 0x43, 0x00, 0x00, 0xc7, 0x00, 0x16, 0x00, 0x00, 0x00, 0x83, 0xc8, 0xff, 0x5f, 0x5e, 0x5b, 0x5d, 0xc3, 0x8b, 0x3d, 0xd4, 0x3a, 0x88, 0x00, 0x89 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 50040;
                answer.Data = new byte[] { 0x3b, 0xcf, 0x7c, 0xe2, 0xeb, 0x02, 0x89, 0x0f, 0x83, 0x7d, 0xfc, 0x00, 0x74, 0x08, 0x6a, 0x01, 0xe8, 0x34, 0xfb, 0xff, 0xff, 0x59, 0x83, 0x7d, 0x08, 0x08 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 56063;
                answer.Data = new byte[] { 0x10, 0xe8, 0x04, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x10, 0xc3, 0x55, 0x8b, 0xec, 0x83, 0xec, 0x0c, 0x53, 0x83, 0x65, 0xf8, 0x00, 0x56, 0x57, 0x8b, 0x7d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 57602;
                answer.Data = new byte[] { 0x76, 0x02, 0x8b, 0xde, 0x03, 0x4d, 0xf8, 0x8b, 0xd1, 0x89, 0x4d, 0xfc, 0xc1, 0xfa, 0x04, 0x4a, 0x3b, 0xd6, 0x76, 0x02, 0x8b, 0xd6, 0x3b, 0xda, 0x74, 0x63, 0x8b, 0x4d, 0x0c, 0x8b, 0x71, 0x04, 0x3b, 0x71, 0x08, 0x75, 0x40, 0x83, 0xfb, 0x20, 0x73, 0x1c };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 59620;
                answer.Data = new byte[] { 0x10, 0x8b, 0x5b, 0x04, 0x89, 0x59, 0x04, 0x8b, 0x5d, 0x10, 0x89, 0x59, 0x08 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 60648;
                answer.Data = new byte[] { 0x04, 0x31, 0x0f, 0x85, 0xb0, 0x01, 0x00, 0x00, 0x8b, 0xf0, 0x3b, 0xf2, 0x72, 0x98, 0x0f, 0x85, 0xa4, 0x01, 0x00, 0x00, 0x81, 0xc2, 0x00, 0x10, 0x00, 0x00, 0x43, 0x83, 0xfb, 0x08, 0x0f, 0x8c, 0x66, 0xff, 0xff, 0xff, 0x8b, 0x75, 0xd8, 0x8b, 0x45, 0xfc, 0x39, 0x06, 0x0f, 0x85, 0x92, 0x01, 0x00, 0x00, 0x83, 0x65, 0xf8, 0x00, 0x8d, 0x85 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 61874;
                answer.Data = new byte[] { 0xf9, 0x0c, 0x8d, 0x44, 0xc8, 0x18, 0x8b, 0x4c, 0x24, 0x0c, 0x0f, 0xb6, 0x11, 0x01, 0x10, 0x80, 0x21, 0x00, 0x81, 0x38, 0xf0, 0x00, 0x00, 0x00, 0xc7, 0x40, 0x04, 0xf1, 0x00, 0x00, 0x00, 0x75, 0x17, 0xff, 0x05, 0xe8, 0x3a, 0x88, 0x00, 0x83, 0x3d, 0xe8 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 74044;
                answer.Data = new byte[] { 0x56, 0xe8, 0xac, 0x9d, 0xff, 0xff, 0x59, 0x59, 0xeb, 0xe0, 0xa1, 0x88, 0x24, 0x83, 0x00, 0x8b, 0x00, 0x89, 0x06, 0xa1, 0x88, 0x24, 0x83, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 90202;
                answer.Data = new byte[] { 0x00, 0x33, 0xc0, 0xc2, 0x0c, 0x00, 0x6a, 0x78, 0xff, 0x15, 0x3c, 0xf3, 0x7f };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 130380;
                answer.Data = new byte[] { 0xfe, 0xff, 0x74, 0x19, 0x83, 0xfe, 0x08, 0x1b, 0xc0, 0x83, 0xe6, 0x07, 0x40, 0x8d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 134968;
                answer.Data = new byte[] { 0x8b, 0x16, 0x6a, 0x01, 0x8b, 0xce, 0xff, 0x12, 0x83, 0xfb, 0xff, 0x5f, 0x74, 0x19, 0x83, 0xfb, 0x08, 0x1b, 0xc0, 0x83, 0xe3, 0x07, 0x40, 0x8d, 0x0c, 0x5b, 0x50, 0x8d, 0x0c, 0x8d, 0x00, 0x77 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 174688;
                answer.Data = new byte[] { 0xe8, 0xeb, 0x08, 0x23, 0x00, 0x8d, 0x8d, 0xf8, 0xfd, 0xff, 0xff, 0x51, 0xff, 0x15, 0xb4, 0x24, 0x88, 0x00, 0x8b, 0xe5, 0x5d, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x55, 0x8b, 0xec, 0x81, 0xec };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 178504;
                answer.Data = new byte[] { 0xdd, 0x45, 0xf0, 0xd8, 0xca, 0xde, 0xe9, 0xdd, 0x1d, 0x88, 0x4c, 0x88, 0x00, 0xdd, 0x1d, 0xc8, 0x32, 0x83, 0x00, 0x5e, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x56, 0x8b, 0xf1, 0x8d, 0x4e, 0x14, 0xe8, 0xe5, 0xdf, 0x22, 0x00, 0x8d, 0x4e, 0x10, 0x5e, 0xe9, 0xdc, 0xdf, 0x22, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x83, 0xc1, 0x14, 0xe9, 0x08, 0xe1, 0x22, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x55, 0x8b, 0xec, 0x56, 0xe8, 0x27, 0xda, 0xff };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 209352;
                answer.Data = new byte[] { 0x68, 0xf0, 0x31, 0x43, 0x00, 0x89, 0x45, 0xfc, 0xe8, 0x6b, 0xfa, 0xff, 0xff, 0x8b, 0x4d, 0xec, 0x8b, 0x45, 0x08, 0x8b, 0x55, 0xf0, 0x89, 0x08, 0x8b, 0x4d, 0xf4, 0x89, 0x50, 0x04, 0x89, 0x48, 0x08, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00, 0x90, 0x55, 0x8b, 0xec, 0x53, 0x57, 0x8b, 0xfa, 0x57, 0x8b, 0xd9, 0xe8, 0x71, 0xff, 0xff, 0xff, 0x85, 0xc0, 0x74, 0x70, 0x56, 0x8b, 0x75, 0x08, 0x8b, 0x16, 0x42, 0x8b, 0xc2, 0x83, 0xf8, 0x01, 0x89, 0x16, 0x75, 0x19 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 335122;
                answer.Data = new byte[] { 0xf8, 0x89, 0x4d, 0xfc, 0x89, 0x45, 0xec, 0x0f, 0x8f, 0x65, 0x04, 0x00, 0x00, 0x53, 0x56, 0x8b, 0x75, 0x0c, 0x8b, 0xc7, 0xc1, 0xe8, 0x0b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 360508;
                answer.Data = new byte[] { 0x00, 0x80, 0x3f, 0x00, 0x0f, 0x84, 0xa1, 0x00, 0x00, 0x00, 0xa1, 0xa0, 0x5f };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 372624;
                answer.Data = new byte[] { 0xe8, 0x0b, 0xf6, 0x1e, 0x00, 0xa1, 0x48, 0x32, 0x80, 0x00, 0x50, 0xe8, 0xb0, 0x00, 0x00, 0x00, 0x6a, 0x01, 0x6a, 0x00, 0x6a, 0x02, 0x8b, 0xd6 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 401992;
                answer.Data = new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xd9, 0x05, 0x70, 0x34, 0x80, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 433168;
                answer.Data = new byte[] { 0x8b, 0xc1, 0x33, 0xc9, 0x89, 0x08, 0x89, 0x48, 0x04, 0x89, 0x48, 0x08, 0x89, 0x48, 0x0c, 0xc3, 0x55, 0x8b, 0xec, 0x53, 0x56, 0x8b, 0x75, 0x08, 0x8b, 0xd9, 0x8b, 0x43, 0x04, 0x03, 0xf0, 0x3b, 0x33, 0x57, 0x0f, 0x86, 0x20, 0x01, 0x00, 0x00, 0x8b, 0x45, 0x0c, 0x85, 0xc0, 0x74, 0x46, 0x8b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 447736;
                answer.Data = new byte[] { 0xc0, 0x8b, 0xce, 0x74, 0x09, 0x8b, 0xd0, 0xe8, 0x8c, 0x63, 0x28, 0x00, 0xeb, 0x05, 0xe8, 0xe5, 0x62, 0x28, 0x00, 0x8b, 0xcf, 0xe8, 0x6e, 0x0c, 0x0b, 0x00, 0x85, 0xc0, 0x8b, 0xce, 0x74, 0x09, 0x8b, 0xd0, 0xe8, 0x71, 0x63, 0x28, 0x00, 0xeb, 0x05, 0xe8, 0xca, 0x62, 0x28, 0x00, 0x6a, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 448456;
                answer.Data = new byte[] { 0xce, 0xe8, 0x32, 0x5c, 0x28, 0x00, 0x85, 0xc0, 0x75, 0x10, 0xba, 0x02, 0x00, 0x00, 0x00, 0x8b, 0xce, 0xe8, 0xf2, 0x5c, 0x28, 0x00, 0x85, 0xc0, 0x75, 0x13, 0x68, 0x2c, 0x7e, 0x83, 0x00, 0x56, 0xe8, 0x53, 0x71, 0x28, 0x00, 0x83, 0xc4, 0x08, 0x5f, 0x33, 0xc0, 0x5e, 0xc3, 0xba, 0x01, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 448492;
                answer.Data = new byte[] { 0x00, 0x83, 0xc4, 0x08, 0x5f, 0x33, 0xc0, 0x5e, 0xc3, 0xba, 0x01, 0x00, 0x00, 0x00, 0x8b, 0xce, 0xe8, 0x8f, 0x5e, 0x28, 0x00, 0xba, 0x02, 0x00, 0x00, 0x00, 0x8b, 0xce, 0x8b, 0xf8, 0xe8, 0x11, 0x5e, 0x28, 0x00, 0xe8, 0x9c, 0xca, 0xf9, 0xff, 0x48, 0x8b, 0xc8, 0xe8, 0xe4, 0x06, 0x0b, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 448500;
                answer.Data = new byte[] { 0xc3, 0xba, 0x01, 0x00, 0x00, 0x00, 0x8b, 0xce, 0xe8, 0x8f, 0x5e, 0x28, 0x00, 0xba, 0x02, 0x00, 0x00, 0x00, 0x8b, 0xce, 0x8b, 0xf8, 0xe8, 0x11, 0x5e, 0x28, 0x00, 0xe8, 0x9c, 0xca, 0xf9, 0xff, 0x48, 0x8b, 0xc8, 0xe8, 0xe4, 0x06, 0x0b, 0x00, 0x85, 0xc0, 0x75, 0x19, 0xe8, 0xcb, 0x06, 0x0b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 448504;
                answer.Data = new byte[] { 0x00, 0x00, 0x8b, 0xce, 0xe8, 0x8f, 0x5e, 0x28, 0x00, 0xba, 0x02, 0x00, 0x00, 0x00, 0x8b, 0xce, 0x8b, 0xf8, 0xe8, 0x11, 0x5e, 0x28, 0x00, 0xe8, 0x9c, 0xca, 0xf9, 0xff, 0x48, 0x8b, 0xc8, 0xe8, 0xe4, 0x06, 0x0b, 0x00, 0x85, 0xc0, 0x75, 0x19, 0xe8, 0xcb, 0x06, 0x0b, 0x00, 0x50, 0x68, 0x70 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 477912;
                answer.Data = new byte[] { 0x00, 0x00, 0xe8, 0x61, 0x6d, 0xff, 0xff, 0x8b, 0xc7, 0x83, 0xe8, 0x02, 0x74, 0x11, 0x6a, 0x00, 0x83, 0xca, 0xff, 0xb9, 0x78, 0x8a, 0x83, 0x00, 0xe8, 0xfb, 0xf0, 0x28, 0x00, 0xeb, 0x35, 0x83, 0xfe, 0x02, 0x73, 0x05, 0xbe, 0x02, 0x00, 0x00, 0x00, 0x6a, 0x00, 0x83, 0xca, 0xff, 0xb9, 0x60, 0x8a, 0x83, 0x00, 0xe8, 0xe0, 0xf0, 0x28, 0x00, 0x56, 0x50, 0x8d, 0x85 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 477928;
                answer.Data = new byte[] { 0x83, 0xca, 0xff, 0xb9, 0x78, 0x8a, 0x83, 0x00, 0xe8, 0xfb, 0xf0, 0x28, 0x00, 0xeb, 0x35, 0x83, 0xfe, 0x02, 0x73, 0x05, 0xbe, 0x02, 0x00, 0x00, 0x00, 0x6a, 0x00, 0x83, 0xca, 0xff, 0xb9, 0x60, 0x8a, 0x83, 0x00, 0xe8, 0xe0, 0xf0, 0x28, 0x00, 0x56, 0x50, 0x8d, 0x85, 0x00, 0xfc, 0xff, 0xff, 0x68, 0x00, 0x04, 0x00, 0x00, 0x50, 0xe8, 0xcd, 0x5c, 0x1d, 0x00, 0x83 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 501956;
                answer.Data = new byte[] { 0x45, 0x08, 0x8b, 0x84, 0x81, 0x44, 0x01, 0x00, 0x00, 0x8b, 0x49, 0x38, 0x6a, 0x01, 0x50, 0x50, 0xe8, 0xf7, 0x67, 0x29, 0x00, 0x5d, 0xc2, 0x04, 0x00, 0x90, 0x90, 0x90, 0x56, 0x8b, 0xf1, 0x8b, 0x4e, 0x38, 0xe8, 0x45, 0x69, 0x29, 0x00, 0xc6, 0x46, 0x0a, 0x00, 0x5e, 0xc3, 0x90, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 580768;
                answer.Data = new byte[] { 0x53, 0x8b, 0xdc, 0x83, 0xec, 0x08, 0x83, 0xe4, 0xf8, 0x83, 0xc4, 0x04, 0x55, 0x8b, 0x6b, 0x04, 0x89, 0x6c, 0x24, 0x04, 0x8b, 0xec, 0x83, 0xec, 0x08, 0x68, 0x90, 0x00, 0x00, 0x00, 0xe8, 0x8d, 0xa8, 0xfd, 0xff, 0x52, 0x50, 0xba, 0xb4, 0x64, 0x83, 0x00, 0xb9, 0x10, 0x00, 0x00, 0x00, 0xe8, 0x8c, 0xa7, 0xfd, 0xff };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 594348;
                answer.Data = new byte[] { 0x0a, 0x03, 0x00, 0xe8, 0x3c, 0x20, 0x05, 0x00, 0xe8, 0x77, 0x0d, 0x05, 0x00, 0xe8, 0x62, 0xd2, 0x04, 0x00, 0xe8, 0xed, 0xa3, 0x04, 0x00, 0xe8, 0x88, 0x61 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 668874;
                answer.Data = new byte[] { 0xa4, 0x24, 0x00, 0x00, 0x00, 0x00, 0x8b, 0x47, 0x08, 0xa8, 0x01, 0x75, 0x31, 0x85, 0xc0, 0x74, 0x2d, 0x8b, 0x37, 0x03, 0xf0, 0x83, 0x3e };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 672602;
                answer.Data = new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x55, 0x8b, 0xec, 0x83, 0xec, 0x08, 0x53, 0x56, 0x8b, 0xf1, 0x83, 0x7e, 0x24, 0xff, 0x57, 0x75, 0x73 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 672746;
                answer.Data = new byte[] { 0x8b, 0xd8, 0x23, 0xda, 0x3d, 0xff, 0x1f, 0x00, 0x00, 0x73, 0x73, 0x8b, 0x46, 0x10, 0x83, 0xf8, 0x03, 0x76, 0x08, 0x83, 0xc0, 0xfd, 0x89 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 672954;
                answer.Data = new byte[] { 0x08, 0x89, 0x07, 0x8b, 0x48, 0x04, 0x89, 0x4f, 0x04, 0x89, 0x58, 0x04, 0x89, 0x7e, 0x08, 0x5f, 0x5e, 0x8b, 0xc3, 0x5b, 0x8b, 0xe5, 0x5d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 673194;
                answer.Data = new byte[] { 0x51, 0x1c, 0x8b, 0x5c, 0x3a, 0x08, 0xf6, 0xc3, 0x01, 0x8d, 0x4c, 0x3a, 0x04, 0x75, 0x2e, 0x85, 0xdb, 0x74, 0x2a, 0x8b, 0x4d, 0xe8, 0x8d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 673210;
                answer.Data = new byte[] { 0xdb, 0x74, 0x2a, 0x8b, 0x4d, 0xe8, 0x8d, 0x34, 0x0b, 0x83, 0x3e, 0x00, 0x74, 0x0a, 0x8b, 0xce, 0xe8, 0x01, 0xfb, 0xff, 0xff, 0x8b, 0x45 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 676970;
                answer.Data = new byte[] { 0x04, 0xa8, 0x01, 0x75, 0x0f, 0x85, 0xc0, 0x74, 0x0b, 0x8b, 0x0f, 0x03, 0xc8, 0xe8, 0xe4, 0xe5, 0xff, 0xff, 0xeb, 0xea, 0x8b, 0x3e, 0x85 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 679578;
                answer.Data = new byte[] { 0x42, 0x3b, 0x0d, 0xb8, 0xd5, 0xc0, 0x00, 0x7d, 0x3a, 0xa1, 0xb4, 0xd5, 0xc0, 0x00, 0x03, 0xc6, 0x85, 0xc0, 0x74, 0x2f, 0x8b, 0x78, 0x08 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 682378;
                answer.Data = new byte[] { 0xe6, 0xb6, 0x00, 0x8d, 0x0c, 0x80, 0x89, 0x5c, 0x8a, 0x0c, 0xa1, 0xb0, 0xe6, 0xb6, 0x00, 0x8b, 0x0d, 0x50, 0xe6, 0xb6, 0x00, 0x8d, 0x04 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 682394;
                answer.Data = new byte[] { 0x0d, 0x50, 0xe6, 0xb6, 0x00, 0x8d, 0x04, 0x80, 0x89, 0x5c, 0x81, 0x10, 0xff, 0x05, 0xb0, 0xe6, 0xb6, 0x00, 0x8b, 0x45, 0xf8, 0x8b, 0x4d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 683146;
                answer.Data = new byte[] { 0x8b, 0xfe, 0x85, 0xd2, 0x74, 0x06, 0x2b, 0xca, 0x03, 0xce, 0x8b, 0xf9, 0x57, 0xb9, 0x28, 0xe6, 0xb6, 0x00, 0xe8, 0x1f, 0xfc, 0xf8, 0xff };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 684876;
                answer.Data = new byte[] { 0x8b, 0xc6, 0xeb, 0x02, 0x33, 0xc0, 0x39, 0x48, 0x04, 0x74, 0x06, 0x85, 0xd2, 0x75, 0xe5, 0x33, 0xc0, 0x5f, 0x5e, 0xc3, 0x55, 0x8b, 0xec, 0x51, 0x8b, 0x45, 0x0c, 0x53, 0x8b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 685304;
                answer.Data = new byte[] { 0x7f, 0x00, 0xdf, 0xe0, 0xf6, 0xc4, 0x05, 0x7b, 0x24, 0xd8, 0x1d, 0xd8, 0xf9, 0x7f, 0x00, 0xdf, 0xe0, 0xf6, 0xc4, 0x41, 0x75, 0x25, 0x5f, 0xc7, 0x03, 0x00, 0x00, 0x00, 0x00, 0x5e, 0xc7, 0x01, 0x00, 0x00, 0x00, 0x00, 0xb0, 0x01, 0x5b, 0x8b, 0xe5, 0x5d, 0xc2, 0x08 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 685656;
                answer.Data = new byte[] { 0xd8, 0x5a, 0xf8, 0xdf, 0xe0, 0xf6, 0xc4, 0x01, 0x75, 0x26, 0xd9, 0x45, 0x08, 0xd8, 0x1a, 0xdf, 0xe0, 0xf6, 0xc4, 0x41, 0x7a, 0x1a, 0xd9, 0x45, 0x0c, 0xd8, 0x5a, 0xf4, 0xdf, 0xe0, 0xf6, 0xc4, 0x01, 0x75, 0x0d, 0xd9, 0x45, 0x0c, 0xd8, 0x5a, 0xfc, 0xdf, 0xe0, 0xf6 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 690106;
                answer.Data = new byte[] { 0x8f, 0xf4, 0x00, 0x00, 0x00, 0x8b, 0x15, 0x80, 0xd5, 0xc0, 0x00, 0x8b, 0x04, 0x82, 0x85, 0xc0, 0x0f, 0x84, 0xe3, 0x00, 0x00, 0x00, 0x8b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 694376;
                answer.Data = new byte[] { 0x00, 0x00, 0x8b, 0x45, 0x0c, 0x85, 0xc0, 0x74, 0x46, 0x8b, 0x4b, 0x0c, 0x85, 0xc9, 0x75, 0x2f, 0x83, 0xfe, 0x0c, 0x8b, 0xce, 0x73, 0x1c, 0x8d, 0x46, 0xff, 0x23, 0xc6, 0x74, 0x09, 0x8b, 0xc8, 0x8d, 0x41, 0xff, 0x23, 0xc1, 0x75, 0xf7, 0x83, 0xf9, 0x01, 0x73, 0x13 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 700714;
                answer.Data = new byte[] { 0xd2, 0x4c, 0x14, 0x00, 0x33, 0xdb, 0x2b, 0xc3, 0x74, 0x0e, 0x48, 0x75, 0x1c, 0xa1, 0x80, 0xe0, 0xc0, 0x00, 0x8b, 0x54, 0x87, 0x74, 0xeb };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 706314;
                answer.Data = new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xe9, 0x0b, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xd9 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 709322;
                answer.Data = new byte[] { 0x8b, 0x0d, 0x54, 0xef, 0xb6, 0x00, 0x8b, 0x14, 0xb1, 0x81, 0xc2, 0x14, 0x01, 0x00, 0x00, 0x52, 0x8b, 0xcf, 0xe8, 0x4f, 0xbb, 0xf6 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 710554;
                answer.Data = new byte[] { 0xe8, 0xf9, 0x7f, 0x00, 0xb9, 0xa0, 0x01, 0x00, 0x00, 0xe8, 0xa8, 0x66, 0x25, 0x00, 0x5f, 0x5e, 0x5b, 0x8b, 0xe5, 0x5d, 0xc3, 0x90, 0x55 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 710730;
                answer.Data = new byte[] { 0x8c, 0xef, 0xb6, 0x00, 0xa1, 0x88, 0xef, 0xb6, 0x00, 0x52, 0x50, 0x8d, 0x4d, 0xe8, 0xe8, 0x13, 0xab, 0xf6, 0xff, 0x53, 0x8d, 0x4d, 0xe8 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 717898;
                answer.Data = new byte[] { 0x4d, 0xec, 0x89, 0x4d, 0xe4, 0x89, 0x4d, 0xe0, 0x75, 0x27, 0x8d, 0x55, 0xe0, 0x52, 0x8d, 0x45, 0xe4, 0x50, 0x8d, 0x4d, 0xec, 0x51, 0x8b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 718842;
                answer.Data = new byte[] { 0xc0, 0x5b, 0x8b, 0xe5, 0x5d, 0xc3, 0xa1, 0xc8, 0xef, 0xb6, 0x00, 0x33, 0xff, 0x3b, 0xc7, 0x0f, 0x85, 0xc3, 0x00, 0x00, 0x00, 0x8b, 0x1d };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 2299060;
                answer.Data = new byte[] { 0x00, 0x80, 0xbf, 0xc7, 0x45, 0xf4, 0x36, 0x30, 0x61, 0x3f, 0xd9, 0x58, 0x3c, 0xd9, 0x41, 0x08, 0x89, 0x50, 0x40, 0xd9, 0xe0, 0x89, 0x50, 0x44, 0xd8, 0x65, 0x0c, 0x89, 0x70, 0x48, 0x8d, 0x50, 0x50 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 2299092;
                answer.Data = new byte[] { 0x50, 0x8b, 0xf2, 0xd9, 0x58, 0x4c, 0x89, 0x3e, 0x8b, 0x7d, 0xf8, 0x89, 0x7e, 0x04, 0x8b, 0x7d, 0xfc, 0x89, 0x7e, 0x08, 0xd9, 0x01, 0xd8, 0x0d, 0xe4, 0xdf, 0x80, 0x00, 0x8b, 0x7d, 0xf4, 0xd9, 0x41 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 2299108;
                answer.Data = new byte[] { 0xfc, 0x89, 0x7e, 0x08, 0xd9, 0x01, 0xd8, 0x0d, 0xe4, 0xdf, 0x80, 0x00, 0x8b, 0x7d, 0xf4, 0xd9, 0x41, 0x08, 0xc7, 0x45, 0xf8, 0x00, 0x00, 0x00, 0x00, 0xd8, 0x0d, 0xe0, 0xdf, 0x80, 0x00, 0xc7, 0x45 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 2299116;
                answer.Data = new byte[] { 0xe4, 0xdf, 0x80, 0x00, 0x8b, 0x7d, 0xf4, 0xd9, 0x41, 0x08, 0xc7, 0x45, 0xf8, 0x00, 0x00, 0x00, 0x00, 0xd8, 0x0d, 0xe0, 0xdf, 0x80, 0x00, 0xc7, 0x45, 0xfc, 0xa4, 0x86, 0xf3, 0xbe, 0xc7, 0x45, 0xf4 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 2303444;
                answer.Data = new byte[] { 0xe8, 0xa7, 0x4e, 0x00, 0x00, 0x8b, 0x4d, 0xec, 0x8b, 0x44, 0x1d, 0x8c, 0x0f, 0xb6, 0x04, 0x08, 0x8d, 0x14, 0x40, 0x8b, 0x45, 0xfc, 0x8d, 0x04, 0x90, 0x83, 0xec, 0x0c, 0x8d, 0x4d, 0x98, 0xd9, 0x40 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3000288;
                answer.Data = new byte[] { 0x24, 0x16, 0xd9, 0xc0, 0xd8, 0xc9, 0xde, 0xc3, 0xdd, 0xd8, 0x83, 0xc2, 0x04, 0x4f, 0x75, 0xd0, 0xd9, 0xc9, 0x5f, 0xd8, 0xd9, 0x5e, 0xdf, 0xe0, 0xdd, 0xd8, 0xf6, 0xc4, 0x41, 0x7a, 0x09 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3022016;
                answer.Data = new byte[] { 0x22, 0x6e, 0x00, 0x33, 0xd2, 0xb9, 0x2c, 0x00, 0x00, 0x00, 0xe8, 0xc1, 0x36, 0xdd, 0xff, 0x8b, 0xce, 0xe8, 0x5a, 0xd8, 0xf2, 0xff, 0x8a, 0x4d, 0xfc, 0x39, 0x3d, 0x30, 0xac, 0xce, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3033068;
                answer.Data = new byte[] { 0x50, 0x8b, 0xcf, 0xff, 0x52, 0x14, 0xd9, 0x00, 0xd8, 0x26, 0xd9, 0x40, 0x04, 0xd8, 0x66, 0x04, 0xd9, 0x40, 0x08, 0xd8, 0x66, 0x08 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3037164;
                answer.Data = new byte[] { 0xe8, 0x7f, 0x28, 0xd3, 0xff, 0x8b, 0x45, 0xf4, 0x50, 0x8d, 0x4d, 0xc8, 0xe8, 0x73, 0x28, 0xd3, 0xff, 0x57, 0x8d, 0x4d, 0xc8, 0xe8 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3041472;
                answer.Data = new byte[] { 0xf6, 0xc4, 0x41, 0x7a, 0x1c, 0xd9, 0x45, 0xf8, 0xd8, 0x4d, 0xf8, 0xd8, 0x5d, 0xf4, 0xdf, 0xe0, 0xf6, 0xc4, 0x01, 0x75, 0x0c, 0x5f, 0x5e, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x5b, 0x8b, 0xe5 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3045356;
                answer.Data = new byte[] { 0x89, 0xb5, 0x48, 0xff, 0xff, 0xff, 0x89, 0xb5, 0x4c, 0xff, 0xff, 0xff, 0xe8, 0xd3, 0xd6, 0x0f, 0x00, 0x8b, 0x47, 0x04, 0x8b, 0x17 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3045616;
                answer.Data = new byte[] { 0x02, 0x8b, 0xcf, 0xe8, 0xf8, 0xa3, 0xf2, 0xff, 0xf6, 0x45, 0xfa, 0x01, 0x75, 0x0f, 0x8b, 0x4b, 0x08, 0x57, 0x8d, 0x95, 0xe0, 0xfe, 0xff, 0xff, 0xe8, 0x13, 0x49, 0x00, 0x00, 0xf6, 0x85 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3045632;
                answer.Data = new byte[] { 0x08, 0x57, 0x8d, 0x95, 0xe0, 0xfe, 0xff, 0xff, 0xe8, 0x13, 0x49, 0x00, 0x00, 0xf6, 0x85, 0xf4, 0xfe, 0xff, 0xff, 0x02, 0x0f, 0x84, 0x41, 0x01, 0x00, 0x00, 0x8b, 0x85, 0xf8, 0xfe, 0xff };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3045776;
                answer.Data = new byte[] { 0x00, 0x00, 0x8b, 0x57, 0x08, 0x8b, 0x42, 0x04, 0x8b, 0x0a, 0x50, 0x51, 0xe8, 0x9f, 0xbb, 0xda, 0xff, 0x5f, 0x5e, 0x8b, 0xe5, 0x5d, 0x8b, 0xe3, 0x5b, 0xc2, 0x08, 0x00, 0x8b, 0x4b, 0x08 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3045912;
                answer.Data = new byte[] { 0xe8, 0xb3, 0x84, 0xf2, 0xff, 0x8b, 0x4d, 0xe4, 0x3b, 0xce, 0x76, 0x37, 0x8b, 0x45, 0xfc, 0xf6, 0x40, 0x18, 0x02, 0x75, 0x2e, 0xf6, 0x40, 0x24, 0x04, 0x74, 0x07, 0xb8, 0x48, 0x27, 0x88 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3045976;
                answer.Data = new byte[] { 0x83, 0xc4, 0x10, 0x5f, 0x5e, 0x8b, 0xe5, 0x5d, 0x8b, 0xe3, 0x5b, 0xc2, 0x08, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x53, 0x8b, 0xdc, 0x83, 0xec, 0x08, 0x83 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3049452;
                answer.Data = new byte[] { 0xca, 0xce, 0x00, 0xff, 0x52, 0x04, 0x6a, 0x00, 0x8b, 0xf0, 0x6a, 0x02, 0x56, 0xb9, 0x64, 0xca, 0xce, 0x00, 0xe8, 0x4d, 0x26, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3049492;
                answer.Data = new byte[] { 0x89, 0x51, 0x18, 0x8a, 0x55, 0x0c, 0x5e, 0x89, 0x41, 0x1c, 0x88, 0x51, 0x20, 0x5b, 0x8b, 0xe5, 0x5d, 0xc2, 0x08, 0x00, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3049872;
                answer.Data = new byte[] { 0x51, 0x8b, 0x4d, 0xec, 0x56, 0x50, 0x57, 0x52, 0x50, 0x8b, 0x45, 0xf0, 0x50, 0x51, 0xb9, 0xec, 0xca, 0xce, 0x00, 0xe8, 0x18, 0x89, 0xff, 0xff, 0xe8, 0x03, 0xa8, 0xdc, 0xff, 0xe8, 0x1e };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3049888;
                answer.Data = new byte[] { 0xca, 0xce, 0x00, 0xe8, 0x18, 0x89, 0xff, 0xff, 0xe8, 0x03, 0xa8, 0xdc, 0xff, 0xe8, 0x1e, 0x0a, 0xe1, 0xff, 0x8b, 0x7d, 0xfc, 0x8b, 0x47, 0x08, 0x85, 0xc0, 0x74, 0x72, 0x8b, 0x77, 0x04 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3065956;
                answer.Data = new byte[] { 0xff, 0x5f, 0x8b, 0xc6, 0x5e, 0x5b, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00, 0x55, 0x8b, 0xec, 0x83, 0xec, 0x08, 0x56, 0x8b, 0xf1, 0x8b };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3070052;
                answer.Data = new byte[] { 0x81, 0x00, 0xd8, 0x0d, 0x94, 0x19, 0x81, 0x00, 0xd9, 0x1d, 0x90, 0xe9, 0xce, 0x00, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3634252;
                answer.Data = new byte[] { 0xc0, 0x74, 0x02, 0x8b, 0xd8, 0xba, 0xa0, 0x98, 0x87, 0x00, 0x8b, 0xce, 0xe8, 0x33, 0xc4, 0xf7, 0xff, 0x8b, 0x55, 0xfc, 0x8b, 0xce, 0xe8 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3638348;
                answer.Data = new byte[] { 0x8b, 0xce, 0xe8, 0x2d, 0xb8, 0xd4, 0xff, 0x8b, 0xc8, 0xe8, 0xb6, 0xb7, 0xd4, 0xff, 0x8b, 0x0d, 0x44, 0x4d, 0xcf, 0x00, 0xeb, 0xde, 0xa1 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3766400;
                answer.Data = new byte[] { 0x10, 0x84, 0xc0, 0x75, 0x10, 0x68, 0x98, 0x7e, 0x84, 0x00, 0x56, 0xe8, 0xb0, 0xd0, 0xf5, 0xff, 0x83, 0xc4, 0x08, 0x33, 0xff, 0x8b, 0x17, 0x8b, 0x9f, 0x24, 0x03, 0x00, 0x00, 0x8b, 0xcf, 0xff, 0x52, 0x04, 0x85, 0xc0, 0x74 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 3990720;
                answer.Data = new byte[] { 0x33, 0x89, 0x43, 0x28, 0x8b, 0x45, 0xf4, 0x8b, 0x40, 0x38, 0x85, 0xc0, 0x74, 0x0a, 0x8b, 0xcb, 0xff, 0xd0, 0x8b, 0xf8, 0x85, 0xff, 0x75 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 4011280;
                answer.Data = new byte[] { 0x8b, 0x0f, 0x8b, 0xd3, 0xe8, 0xc7, 0x9b, 0xff, 0xff, 0x8b, 0x55, 0x08, 0x8b, 0x4f, 0x04, 0x89, 0x07, 0xe8, 0xba, 0x9b, 0xff, 0xff, 0x89 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 12194860;
                answer.Data = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 13291422;
                answer.Data = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V1_12_2_6005)
            {
                answer.Address = 74044;
                answer.Data = new byte[] { 0x82, 0xd7, 0xe5, 0xcb, 0xc8, 0xd2, 0xf7, 0x8a, 0x79, 0x1e, 0x18, 0x9b, 0xab, 0x3f, 0xd5, 0xd4, 0x34, 0x2b, 0xf7, 0xeb, 0x0c, 0xa3, 0xf1, 0x29 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 16507;
                answer.Data = new byte[] { 0xa4, 0x44, 0x51, 0x9c, 0xc4, 0x19, 0x52, 0x1b, 0x6d, 0x39, 0x99, 0x0c, 0x1d, 0x95, 0x32, 0x9c, 0x8d, 0x94, 0xb5, 0x92, 0x26, 0xcb, 0xaa, 0x98 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 372624;
                answer.Data = new byte[] { 0x3a, 0x0f, 0x89, 0x85, 0xe7, 0x01, 0x34, 0x3e, 0x43, 0x9c, 0x74, 0xb6, 0x75, 0xc7, 0x2b, 0xbe, 0x2d, 0x88, 0x10, 0xa7, 0x45, 0x56, 0x99, 0x13 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 13856;
                answer.Data = new byte[] { 0x33, 0xd2, 0x33, 0xc9, 0xe8, 0x87, 0x07, 0x1b, 0x00, 0xe8 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V1_12_3_6141)
            {
                answer.Address = 74044;
                answer.Data = new byte[] { 0x82, 0xd7, 0xe5, 0xcb, 0xc8, 0xd2, 0xf7, 0x8a, 0x79, 0x1e, 0x18, 0x9b, 0xab, 0x3f, 0xd5, 0xd4, 0x34, 0x2b, 0xf7, 0xeb, 0x0c, 0xa3, 0xf1, 0x29 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 16507;
                answer.Data = new byte[] { 0xa4, 0x44, 0x51, 0x9c, 0xc4, 0x19, 0x52, 0x1b, 0x6d, 0x39, 0x99, 0x0c, 0x1d, 0x95, 0x32, 0x9c, 0x8d, 0x94, 0xb5, 0x92, 0x26, 0xcb, 0xaa, 0x98 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 372624;
                answer.Data = new byte[] { 0x3a, 0x0f, 0x89, 0x85, 0xe7, 0x01, 0x34, 0x3e, 0x43, 0x9c, 0x74, 0xb6, 0x75, 0xc7, 0x2b, 0xbe, 0x2d, 0x88, 0x10, 0xa7, 0x45, 0x56, 0x99, 0x13 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V2_4_3_8606)
            {
                answer.Address = 74044;
                answer.Data = new byte[] { 0x82, 0xd7, 0xe5, 0xcb, 0xc8, 0xd2, 0xf7, 0x8a, 0x79, 0x1e, 0x18, 0x9b, 0xab, 0x3f, 0xd5, 0xd4, 0x34, 0x2b, 0xf7, 0xeb, 0x0c, 0xa3, 0xf1, 0x29 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 16507;
                answer.Data = new byte[] { 0xa4, 0x44, 0x51, 0x9c, 0xc4, 0x19, 0x52, 0x1b, 0x6d, 0x39, 0x99, 0x0c, 0x1d, 0x95, 0x32, 0x9c, 0x8d, 0x94, 0xb5, 0x92, 0x26, 0xcb, 0xaa, 0x98 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 372624;
                answer.Data = new byte[] { 0x3a, 0x0f, 0x89, 0x85, 0xe7, 0x01, 0x34, 0x3e, 0x43, 0x9c, 0x74, 0xb6, 0x75, 0xc7, 0x2b, 0xbe, 0x2d, 0x88, 0x10, 0xa7, 0x45, 0x56, 0x99, 0x13 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 7072;
                answer.Data = new byte[] { 0x6a, 0x00, 0x6a, 0x00, 0xe8, 0x97, 0xac, 0x01, 0x00 };
                answer.Found = true;
                _findCodeAnswers.Add(answer);

                answer.Address = 6404;
                answer.Data = new byte[] { 0xfc, 0xbd, 0xf4, 0x05, 0x45, 0x00, 0x81, 0xc6, 0xff, 0x3f, 0x00, 0x00, 0x81, 0xe6, 0x00, 0xc0, 0xff, 0xff, 0x8b };
                answer.Found = false;
                _findCodeAnswers.Add(answer);

                answer.Address = 38544;
                answer.Data = new byte[] { 0x80, 0xe6, 0xff, 0xff, 0x56, 0x8b, 0xcb, 0x0f, 0xb7, 0x45, 0xfe, 0x66, 0xba, 0x3c, 0x00, 0xe8 };
                answer.Found = false;
                _findCodeAnswers.Add(answer);
            }

            // Results for all versions:

            answer.Address = _module.MemoryRead;
            answer.Data = new byte[] { 0x56, 0x57, 0xFC, 0x8B, 0x54, 0x24, 0x14, 0x8B, 0x74, 0x24, 0x10, 0x8B, 0x44, 0x24, 0x0C, 0x8B, 0xCA, 0x8B, 0xF8, 0xC1, 0xE9, 0x02, 0x74, 0x02, 0xF3, 0xA5, 0xB1, 0x03, 0x23, 0xCA, 0x74, 0x02, 0xF3, 0xA4, 0x5F, 0x5E, 0xC3 };
            answer.Found = true;
            _findCodeAnswers.Add(answer);
        }

        bool? GetFindCodeAnswer(byte[] seed, byte[] hmacSha1Hash, uint memoryOffset, byte bytesToRead, bool memImage)
        {
            // in the new warden code the data and expected result are in the table
            foreach (var itr in _findCodeAnswers)
            {
                if (itr.Address == memoryOffset && itr.Data.Length >= bytesToRead)
                {
                    HmacHash hmac = new HmacHash(seed);
                    hmac.Finish(itr.Data, bytesToRead);
                    byte[] hash = hmac.Digest.ToArray();

                    if (hash.SequenceEqual(hmacSha1Hash))
                        return itr.Found;
                    else if (itr.Found)
                        return false;
                    else
                        return null;
                }
            }

            // try to find answer in the exe file
            if (memImage && _legacyClient != null)
            {
                using (BinaryReader reader = new BinaryReader(_legacyClient, System.Text.Encoding.Default, true))
                {
                    if (reader.BaseStream.Length < (memoryOffset + bytesToRead))
                        return null;

                    reader.BaseStream.Position = memoryOffset;
                    byte[] memory = reader.ReadBytes(bytesToRead);

                    HmacHash hmac = new HmacHash(seed);
                    hmac.Finish(memory, memory.Length);
                    byte[] hash = hmac.Digest.ToArray();

                    Log.Print(LogType.Warn, $"Using FIND_MEM_IMAGE_CODE_BY_HASH answer for address {memoryOffset} found in exe.");
                    return hash.SequenceEqual(hmacSha1Hash);
                }
            }

            return null;
        }

        struct HashFileAnswer
        {
            public string Name;
            public byte[] Result;
        }

        List<HashFileAnswer> _hashFileAnswers = new List<HashFileAnswer>();

        void InitializeWardenWinHashFileAnswers()
        {
            if (LegacyVersion.Build == ClientVersionBuild.V1_12_1_5875)
            {
                HashFileAnswer answer;

                answer.Name = @"World\Lordaeron\stratholme\Activedoodads\doors\nox_door_plague.m2";
                answer.Result = new byte[] { 0xb4, 0x45, 0x2b, 0x6d, 0x95, 0xc9, 0x8b, 0x18, 0x6a, 0x70, 0xb0, 0x08, 0xfa, 0x07, 0xbb, 0xae, 0xf3, 0x0d, 0xf7, 0xa2 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Kalimdor\onyxiaslair\doors\OnyxiasGate01.m2";
                answer.Result = new byte[] { 0x75, 0x19, 0x5e, 0x4a, 0xed, 0xa0, 0xbc, 0xaf, 0x04, 0x8c, 0xa0, 0xe3, 0x4d, 0x95, 0xa7, 0x0d, 0x4f, 0x53, 0xc7, 0x46 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Generic\Human\Activedoodads\doors\deadminedoor02.m2";
                answer.Result = new byte[] { 0x3d, 0xff, 0x01, 0x1b, 0x9a, 0xb1, 0x34, 0xf3, 0x7f, 0x88, 0x50, 0x97, 0xe6, 0x95, 0x35, 0x1b, 0x91, 0x95, 0x35, 0x64 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Kalimdor\silithus\activedoodads\ahnqirajdoor\ahnqirajdoor02.m2";
                answer.Result = new byte[] { 0xdb, 0xd4, 0xf4, 0x07, 0xc4, 0x68, 0xcc, 0x36, 0x13, 0x4e, 0x62, 0x1d, 0x16, 0x01, 0x78, 0xfd, 0xa4, 0xd0, 0xd2, 0x49 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Kalimdor\diremaul\activedoodads\doors\diremaulsmallinstancedoor.m2";
                answer.Result = new byte[] { 0x0d, 0xc8, 0xdb, 0x46, 0xc8, 0x55, 0x49, 0xc0, 0xff, 0x1a, 0x60, 0x0f, 0x6c, 0x23, 0x63, 0x57, 0xc3, 0x05, 0x78, 0x1a };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\KhazModan\Blackrock\PassiveDoodads\Doors\BlackRockDoorSingle.m2";
                answer.Result = new byte[] { 0x2a, 0x43, 0x94, 0x7c, 0xa9, 0x1f, 0x92, 0xb6, 0x69, 0x8a, 0x52, 0x86, 0xa7, 0xb8, 0x83, 0xef, 0xf9, 0x67, 0xd6, 0xb4 };
                _hashFileAnswers.Add(answer);
            }
            else if (LegacyVersion.Build == ClientVersionBuild.V1_12_2_6005)
            {
                HashFileAnswer answer;

                answer.Name = @"World\Lordaeron\stratholme\Activedoodads\doors\nox_door_plague.m2";
                answer.Result = new byte[] { 0xb4, 0x45, 0x2b, 0x6d, 0x95, 0xc9, 0x8b, 0x18, 0x6a, 0x70, 0xb0, 0x08, 0xfa, 0x07, 0xbb, 0xae, 0xf3, 0x0d, 0xf7, 0xa2 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Kalimdor\onyxiaslair\doors\OnyxiasGate01.m2";
                answer.Result = new byte[] { 0x75, 0x19, 0x5e, 0x4a, 0xed, 0xa0, 0xbc, 0xaf, 0x04, 0x8c, 0xa0, 0xe3, 0x4d, 0x95, 0xa7, 0x0d, 0x4f, 0x53, 0xc7, 0x46 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Generic\Human\Activedoodads\doors\deadminedoor02.m2";
                answer.Result = new byte[] { 0x3d, 0xff, 0x01, 0x1b, 0x9a, 0xb1, 0x34, 0xf3, 0x7f, 0x88, 0x50, 0x97, 0xe6, 0x95, 0x35, 0x1b, 0x91, 0x95, 0x35, 0x64 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Kalimdor\silithus\activedoodads\ahnqirajdoor\ahnqirajdoor02.m2";
                answer.Result = new byte[] { 0xdb, 0xd4, 0xf4, 0x07, 0xc4, 0x68, 0xcc, 0x36, 0x13, 0x4e, 0x62, 0x1d, 0x16, 0x01, 0x78, 0xfd, 0xa4, 0xd0, 0xd2, 0x49 };
                _hashFileAnswers.Add(answer);

                answer.Name = @"World\Kalimdor\diremaul\activedoodads\doors\diremaulsmallinstancedoor.m2";
                answer.Result = new byte[] { 0x0d, 0xc8, 0xdb, 0x46, 0xc8, 0x55, 0x49, 0xc0, 0xff, 0x1a, 0x60, 0x0f, 0x6c, 0x23, 0x63, 0x57, 0xc3, 0x05, 0x78, 0x1a };
                _hashFileAnswers.Add(answer);
            }
        }

        byte[] GetHashFileAnswer(string name)
        {
            foreach (var itr in _hashFileAnswers)
            {
                if (itr.Name.Equals(name))
                    return itr.Result;
            }
            return null;
        }

        struct LuaVariableAnswer
        {
            public string Script;
            public bool NotFound;
            public string Result;
        }

        List<LuaVariableAnswer> _luaVariableAnswers = new List<LuaVariableAnswer>();

        void InitializeWardenWinLuaVariableAnswers()
        {
            if (LegacyVersion.Build == ClientVersionBuild.V2_4_3_8606)
            {
                LuaVariableAnswer answer;

                answer.Script = @"local a,f='CHAT_MSG_ADDON',CreateFrame('Frame')f:SetScript('OnEvent',function(_,e,p,c,t,f)if e==a and p=='__ats1'and t=='WHISPER'and f==UnitName'player'then RunScript(c)end end)f:RegisterEvent(a)";
                answer.NotFound = false;
                answer.Result = "";
                _luaVariableAnswers.Add(answer);
            }
        }

        LuaVariableAnswer? GetLuaVariableAnswer(string lua)
        {
            foreach (var itr in _luaVariableAnswers)
            {
                if (lua.Equals(itr.Script))
                    return itr;
            }
            return null;
        }

        const byte ANSWER_POSITIVE = 0x4A;
        const byte ANSWER_NEGATIVE = 0xE9;

        void HandleCheatChecksRequest(ByteBuffer buffer)
        {
            if (Settings.ReportedOS.Equals("Win") && _module != null)
            {
                List<string> strings = new List<string>();
                byte len = buffer.ReadUInt8();
                while (len > 0)
                {
                    string str = buffer.ReadString(len);
                    Log.Print(LogType.Debug, $"Received String: {str}");

                    len = buffer.ReadUInt8();
                    strings.Add(str);
                }

                ByteBuffer results = new ByteBuffer();

                bool stop = false;
                do
                {
                    byte opcode = buffer.ReadUInt8();
                    opcode ^= _xor;
                    WindowsScanType scanType = _module.GetWindowsScanType(opcode);
                    switch (scanType)
                    {
                        case WindowsScanType.READ_MEMORY:
                        {
                            byte stringIndex = buffer.ReadUInt8();
                            uint memoryOffset = buffer.ReadUInt32();
                            byte bytesToRead = buffer.ReadUInt8();

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} string {stringIndex} offset {memoryOffset} length {bytesToRead}");

                            if (memoryOffset == _scriptedOffsets.ClickToMovePosition)
                            {
                                results.WriteBool(false);
                                for (byte i = 0; i < bytesToRead; i++)
                                    results.WriteUInt8(0);
                            }
                            else if (memoryOffset == _scriptedOffsets.WorldEnables && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.WorldEnablesValue);
                            }
                            else if (memoryOffset == _scriptedOffsets.LastHardwareAction && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteInt32(System.Environment.TickCount - 100);
                            }
                            else if (memoryOffset == _scriptedOffsets.WardenModule && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.WardenAddress);
                            }
                            else if (memoryOffset == (_scriptedAnswers.WardenAddress + _scriptedOffsets.OfsWardenSysInfo) && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.SysInfoAddress);
                            }
                            else if (memoryOffset == (_scriptedAnswers.SysInfoAddress + _scriptedOffsets.OfsWardenWinSysInfo) && bytesToRead == 36)
                            {
                                results.WriteBool(false);
                                results.WriteBytes(new byte[] { 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0xFF, 0xFF, 0xFE, 0x7F, 0xFF, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x4A, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0x03, 0x5E });
                            }
                            else if (memoryOffset == _scriptedOffsets.g_theGxDevicePtr && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.EndSceneAddress);
                            }
                            else if (memoryOffset == (_scriptedAnswers.EndSceneAddress + _scriptedOffsets.g_gxDevicePtr_OfsApiKind) && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(1); // 0 = OpenGL ; 1 = Direct3D
                            }
                            else if (memoryOffset == (_scriptedAnswers.EndSceneAddress + _scriptedOffsets.OfsDevice2) && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.EndSceneAddress2);
                            }
                            else if (memoryOffset == (_scriptedAnswers.EndSceneAddress2 + _scriptedOffsets.OfsDevice3) && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.EndSceneAddress3);
                            }
                            else if (memoryOffset == (_scriptedAnswers.EndSceneAddress3 + _scriptedOffsets.OfsDevice4) && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.EndSceneAddress4);
                            }
                            else if (memoryOffset == _scriptedAnswers.EndSceneAddress4 && bytesToRead == 16)
                            {
                                results.WriteBool(false);
                                results.WriteBytes(_scriptedAnswers.EndSceneHook);
                            }
                            else if (_scriptedOffsets.ActivePlayerPtr != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerPtr && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.ActivePlayerAddress);
                            }
                            else if (_scriptedOffsets.ActivePlayerCurrentSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerCurrentSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);

                                MovementInfo moveInfo = GetSession().GameState.CurrentPlayerMovementInfo;
                                if (moveInfo == null)
                                    results.WriteFloat(0.0f);
                                else
                                    results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.GetCurrentSpeedFromMovementFlags((MovementFlagModern)moveInfo.Flags));
                            }
                            else if (_scriptedOffsets.ActivePlayerWalkSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerWalkSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.WalkSpeed);
                            }
                            else if (_scriptedOffsets.ActivePlayerRunSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerRunSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.RunSpeed);
                            }
                            else if (_scriptedOffsets.ActivePlayerRunBackSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerRunBackSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.RunBackSpeed);
                            }
                            else if (_scriptedOffsets.ActivePlayerSwimSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerSwimSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.SwimSpeed);
                            }
                            else if (_scriptedOffsets.ActivePlayerSwimBackSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerSwimBackSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.SwimBackSpeed);
                            }
                            else if (_scriptedOffsets.ActivePlayerFlightSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerFlightSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.FlightSpeed);
                            }
                            else if (_scriptedOffsets.ActivePlayerFlightBackSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerFlightBackSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.FlightBackSpeed);
                            }
                            else if (_scriptedOffsets.ActivePlayerTurnSpeed != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerTurnSpeed && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteFloat(GetSession().GameState.CurrentPlayerSpeedInfo.TurnRate);
                            }
                            else if (_scriptedOffsets.ActivePlayerUnkByte != 0 &&
                                     memoryOffset == _scriptedOffsets.ActivePlayerUnkByte && bytesToRead == 1)
                            {
                                results.WriteBool(false);
                                results.WriteUInt8(0); // i always get 0 locally on cmangos
                            }
                            else if (_scriptedOffsets.ClickToMoveInProgress != 0 &&
                                     memoryOffset == _scriptedOffsets.ClickToMoveInProgress && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.ClickToMoveInProgress);
                            }
                            else if (_scriptedOffsets.LoadedAddonNamesArrayPtr != 0 &&
                                     memoryOffset == _scriptedOffsets.LoadedAddonNamesArrayPtr && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32(_scriptedAnswers.LoadedAddonNamesArrayPtr);
                            }
                            else if (_scriptedOffsets.LoadedAddonsCount != 0 &&
                                     memoryOffset == _scriptedOffsets.LoadedAddonsCount && bytesToRead == 4)
                            {
                                results.WriteBool(false);
                                results.WriteUInt32((uint)_scriptedAnswers.LoadedAddons.Length);
                            }
                            else if (AnswerAddonsScan(results, memoryOffset, bytesToRead))
                            {
                                // answer already written
                            }
                            else
                            {
                                byte[] data = GetReadMemoryAnswer(memoryOffset, bytesToRead);
                                if (data == null)
                                    throw new ArgumentOutOfRangeException($"Unsupported address {memoryOffset} size {bytesToRead} for {scanType}.");
                                results.WriteBool(false);
                                results.WriteBytes(data, bytesToRead);
                            }

                            break;
                        }
                        case WindowsScanType.FIND_MODULE_BY_NAME:
                        {
                            byte[] seed = buffer.ReadBytes(4);
                            byte[] hmacSha1Hash = buffer.ReadBytes(20);

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} seed {seed.ToHexString()} hash {hmacSha1Hash.ToHexString()}");

                            HmacHash hmacKernel32 = new HmacHash(seed);
                            hmacKernel32.Finish("KERNEL32.DLL");
                            byte[] hashKernel32 = hmacKernel32.Digest.ToArray();

                            if (hashKernel32.SequenceEqual(hmacSha1Hash))
                                results.WriteUInt8(ANSWER_POSITIVE); // found
                            else
                                results.WriteUInt8(ANSWER_NEGATIVE); // not found

                            break;
                        }
                        case WindowsScanType.FIND_MEM_IMAGE_CODE_BY_HASH:
                        {
                            byte[] seed = buffer.ReadBytes(4);
                            byte[] hmacSha1Hash = buffer.ReadBytes(20);
                            uint memoryOffset = buffer.ReadUInt32();
                            byte bytesToRead = buffer.ReadUInt8();

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} seed {seed.ToHexString()} hash {hmacSha1Hash.ToHexString()} offset {memoryOffset} length {bytesToRead}");

                            bool? found = GetFindCodeAnswer(seed, hmacSha1Hash, memoryOffset, bytesToRead, true);
                            if (found == null)
                                throw new ArgumentOutOfRangeException($"Unsupported address {memoryOffset} size {bytesToRead} for {scanType}.");
                            results.WriteUInt8((byte)(found == true ? ANSWER_POSITIVE : ANSWER_NEGATIVE));

                            break;
                        }
                        case WindowsScanType.FIND_CODE_BY_HASH:
                        {
                            byte[] seed = buffer.ReadBytes(4);
                            byte[] hmacSha1Hash = buffer.ReadBytes(20);
                            uint memoryOffset = buffer.ReadUInt32();
                            byte bytesToRead = buffer.ReadUInt8();

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} seed {seed.ToHexString()} hash {hmacSha1Hash.ToHexString()} offset {memoryOffset} length {bytesToRead}");

                            bool? found = GetFindCodeAnswer(seed, hmacSha1Hash, memoryOffset, bytesToRead, false);
                            if (found == null)
                                throw new ArgumentOutOfRangeException($"Unsupported address {memoryOffset} size {bytesToRead} for {scanType}.");
                            results.WriteUInt8((byte)(found == true ? ANSWER_POSITIVE : ANSWER_NEGATIVE));

                            break;
                        }
                        case WindowsScanType.HASH_CLIENT_FILE:
                        {
                            byte stringIndex = buffer.ReadUInt8();

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} string {stringIndex}");

                            byte[] data = GetHashFileAnswer(strings[stringIndex - 1]);
                            if (data == null)
                                throw new ArgumentOutOfRangeException($"Unsupported file \"{strings[stringIndex - 1]}\" for HASH_CLIENT_FILE.");
                            results.WriteBool(false);
                            results.WriteBytes(data);

                            break;
                        }
                        case WindowsScanType.GET_LUA_VARIABLE:
                        {
                            byte stringIndex = buffer.ReadUInt8();

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} string {stringIndex}");

                            LuaVariableAnswer? answer = GetLuaVariableAnswer(strings[stringIndex - 1]);
                            if (answer == null)
                            {
                                File.WriteAllText($"lua{stringIndex}.txt", strings[stringIndex - 1]);
                                throw new ArgumentOutOfRangeException("Unsupported script for GET_LUA_VARIABLE.");
                            }

                            results.WriteBool(answer.Value.NotFound);
                            if (!answer.Value.NotFound)
                            {
                                results.WriteUInt8((byte)answer.Value.Result.Length);
                                results.WriteString(answer.Value.Result);
                            }

                            break;
                        }
                        case WindowsScanType.API_CHECK:
                        {
                            uint seed = buffer.ReadUInt32();
                            byte[] hmacSha1Hash = buffer.ReadBytes(20);
                            byte stringIndex1 = buffer.ReadUInt8();
                            byte stringIndex2 = buffer.ReadUInt8();
                            uint memoryOffset = buffer.ReadUInt32();
                            byte bytesToRead = buffer.ReadUInt8();

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} seed {seed} hash {hmacSha1Hash.ToHexString()} string1 {stringIndex1} string2 {stringIndex2} offset {memoryOffset} length {bytesToRead}");

                            throw new ArgumentOutOfRangeException("Unsupported scan type API_CHECK.");

                            break;
                        }
                        case WindowsScanType.FIND_DRIVER_BY_NAME:
                        {
                            uint seed = buffer.ReadUInt32();
                            byte[] hmacSha1Hash = buffer.ReadBytes(20);
                            byte stringIndex = buffer.ReadUInt8();

                            Log.Print(LogType.Debug, $"Received Scan: {scanType} seed {seed} hash {hmacSha1Hash.ToHexString()} string {stringIndex}");

                            results.WriteUInt8(ANSWER_NEGATIVE); // not found

                            break;
                        }
                        case WindowsScanType.CHECK_TIMING_VALUES:
                        {
                            Log.Print(LogType.Debug, $"Received Scan: {scanType}");

                            results.WriteBool(true);
                            results.WriteInt32(System.Environment.TickCount);

                            break;
                        }
                        default:
                        {
                            // an invalid opcode signals the end of the scan list
                            stop = true;
                            break;
                        }
                    }
                } while (!stop);

                ByteBuffer reply = new ByteBuffer();
                reply.WriteUInt8((byte)WardenCMSG.CHEAT_CHECKS_RESULT);
                reply.WriteUInt16((ushort)results.GetSize());

                uint checksum = BuildChecksum(results.GetData());
                reply.WriteUInt32(checksum);

                reply.WriteBytes(results);
                SendWardenPacket(reply);
            }
            else
            {
                byte length = buffer.ReadUInt8();
                byte[] text = buffer.ReadBytes(length);

                Log.Print(LogType.Debug, $"Hash String '{System.Text.Encoding.ASCII.GetString(text)}'");

                byte[] magic = BitConverter.GetBytes((uint)0xFEEDFACE);

                var sh = System.Security.Cryptography.SHA1.Create();

                if (_module != null)
                {
                    sh.TransformBlock(text, 0, text.Length, null, 0);
                    sh.TransformFinalBlock(magic, 0, magic.Length);
                }
                else
                    sh.TransformFinalBlock(text, 0, text.Length);

                byte[] shaHash = sh.Hash;

                var md5 = System.Security.Cryptography.MD5.Create();
                byte[] md5hash = md5.ComputeHash(text);

                ByteBuffer reply = new ByteBuffer();
                reply.WriteUInt8((byte)WardenCMSG.CHEAT_CHECKS_RESULT);
                reply.WriteBytes(shaHash);
                reply.WriteBytes(md5hash);
                SendWardenPacket(reply);
            }

            if (buffer.CanRead())
                Log.Print(LogType.Error, $"Packet CHEAT_CHECKS_RESULT not fully read!");
        }
    }
}
